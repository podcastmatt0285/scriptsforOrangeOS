package door

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/hkdf"
)

// Client to client. Two clients in the same host session get a sealed
// link: the host carries its bytes between their two tunnels but holds no
// key to them. Over that carried stream the two clients run their own
// exchange (fresh X25519 and ML-KEM-768), swap fresh hole-1 seeds and then
// run a tunnel of their own, with its own hole-3 chain on every packet.
// Hole 2 is left out because the host knows it.
//
// The host sits in the middle of the exchange, so the two people compare
// five safety words. The words come from the exchange, and the side that
// starts commits to its keys before it sees the other side's, so a host in
// the middle gets one blind try per link at matching words (1 in 2^40).
// No file moves in either direction until both people said the words match.

const (
	// PeerKind: a client asks its host for a sealed link to another client
	// (meta: that client's name); the host then asks the other client
	// (meta: the asker's name).
	PeerKind = "peer"
	// WhoKind: a client asks its host who else is connected.
	WhoKind = "who"
	// SafetyWordCount is how many words the two people compare.
	SafetyWordCount = 5

	wordsOKKind   = "words-ok"
	peerVersion   = 1
	peerNonceLen  = 32
	peerSetupTime = 30 * time.Second
	commitLen     = sha512.Size
	msgALen       = 1 + 32 + peerNonceLen
	msgBLen       = 1 + 32 + mlkem.EncapsulationKeySize768 + peerNonceLen
	revealLen     = msgALen + mlkem.CiphertextSize768
)

// ErrWordsNotConfirmed is what a sealed link says before both people
// compared the safety words.
var ErrWordsNotConfirmed = errors.New("compare the safety words first")

// PeerLink is a sealed link from this client to another client in the
// same session.
type PeerLink struct {
	T     *Tunnel // the inner tunnel, sealed end to end
	Words string  // the safety words both screens show
	// Started says whether this side opened the link.
	Started bool

	mu     sync.Mutex
	okSelf bool // this side's person said the words match
	okPeer bool // the other side's person said so
	inner  Opener
	onPeer func() // runs once the other side's person confirmed
}

// SetOnPeerConfirmed sets what runs once the other side's person said the
// words match. If they already did, f runs now.
func (l *PeerLink) SetOnPeerConfirmed(f func()) {
	l.mu.Lock()
	already := l.okPeer
	if !already {
		l.onPeer = f
	}
	l.mu.Unlock()
	if already {
		f()
	}
}

// Confirmed says whether each side's person said the words match.
func (l *PeerLink) Confirmed() (self, peer bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.okSelf, l.okPeer
}

// Confirm records that this side's person said the words match, and
// tells the other side.
func (l *PeerLink) Confirm() error {
	l.mu.Lock()
	if l.okSelf {
		l.mu.Unlock()
		return nil
	}
	l.okSelf = true
	l.mu.Unlock()
	ch, err := l.T.OpenChannel(wordsOKKind, nil, peerSetupTime)
	if err != nil {
		return err
	}
	return ch.Close()
}

// SendItem offers a file or folder over the sealed link. Like the
// tunnel's SendItem it doesn't ask this side's person; the caller does.
func (l *PeerLink) SendItem(path string, progress Progress) (string, error) {
	if self, _ := l.Confirmed(); !self {
		return "", ErrWordsNotConfirmed
	}
	return SendItem(l.T, path, progress)
}

// open answers channels the other client opens on the sealed link: its
// person's confirmation, and transfers once this side's person confirmed.
func (l *PeerLink) open(kind string, meta []byte) (func(*Channel), string) {
	switch kind {
	case wordsOKKind:
		l.mu.Lock()
		l.okPeer = true
		f := l.onPeer
		l.onPeer = nil
		l.mu.Unlock()
		if f != nil {
			go f()
		}
		return func(ch *Channel) { _ = ch.Close() }, ""
	case XferKind:
		if self, _ := l.Confirmed(); !self {
			return nil, "the safety words aren't confirmed on " + l.T.Self + " yet"
		}
		if l.inner == nil {
			return nil, "refused"
		}
		return l.inner(kind, meta)
	}
	return nil, "not offered on a sealed link"
}

// PeerConfig is what both ends of a sealed link need.
type PeerConfig struct {
	Sealer Sealer
	Policy RekeyPolicy // used by the side that starts the link
	Opener Opener      // transfers the other client offers
}

// DialPeer asks the host, over this client's tunnel, for a sealed link to
// another client, then runs the exchange with it.
func DialPeer(t *Tunnel, peer string, cfg PeerConfig) (*PeerLink, error) {
	if err := ValidName(peer); err != nil {
		return nil, err
	}
	if peer == t.Self {
		return nil, errors.New("that's this device")
	}
	ch, err := t.OpenChannel(PeerKind, []byte(peer), ApproveWait+peerSetupTime)
	if err != nil {
		return nil, err
	}
	l, err := setupPeer(ch, true, t.Self, peer, t.SessionID, cfg)
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	return l, nil
}

// AcceptPeer runs the exchange on a link the host opened to this client
// for another client (peer, as the host named it).
func AcceptPeer(ch *Channel, t *Tunnel, peer string, cfg PeerConfig) (*PeerLink, error) {
	if err := ValidName(peer); err != nil || peer == t.Self {
		_ = ch.Close()
		return nil, errors.New("the host asked for a link with a bad name")
	}
	l, err := setupPeer(ch, false, t.Self, peer, t.SessionID, cfg)
	if err != nil {
		_ = ch.Close()
		return nil, err
	}
	return l, nil
}

// peerKeys is what the exchange leaves both sides holding.
type peerKeys struct {
	secret     []byte // X25519 then ML-KEM shared secrets
	salt       []byte // the whole exchange, hashed
	transcript []byte // the part of it the words come from
	a2b, b2a   [32]byte
}

func (k *peerKeys) wipe() {
	wipe(k.secret)
	wipe(k.a2b[:])
	wipe(k.b2a[:])
}

func writeLP(h hash.Hash, s string) {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(s)))
	h.Write(n[:])
	h.Write([]byte(s))
}

func peerCommit(msgA []byte) []byte {
	h := sha512.New()
	h.Write([]byte("ssh-vault e2e commit v1"))
	h.Write(msgA)
	return h.Sum(nil)
}

// peerExchange runs the three messages between the two clients:
//
//	A -> B  commit: SHA-512 of A's X25519 key and nonce
//	B -> A  B's X25519 key, ML-KEM-768 key and nonce
//	A -> B  A's X25519 key and nonce (B checks them against the commit),
//	        and an ML-KEM ciphertext to B's key
//
// The safety words cover the commit and both keys, all fixed before either
// side sees the other's. The ML-KEM ciphertext goes into the keys only.
func peerExchange(rw io.ReadWriter, starts bool, a, b string, sid [sessionIDBytes]byte) (*peerKeys, error) {
	bad := errors.New("the other client's keys didn't check out")
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, peerNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	var commit, msgA, msgB, ct, ss1, ss2 []byte
	if starts {
		msgA = append([]byte{peerVersion}, x.PublicKey().Bytes()...)
		msgA = append(msgA, nonce...)
		commit = peerCommit(msgA)
		if err := writeFrame(rw, commit); err != nil {
			return nil, err
		}
		if msgB, err = readFrame(rw); err != nil {
			return nil, err
		}
		if len(msgB) != msgBLen || msgB[0] != peerVersion {
			return nil, bad
		}
		peerX, err := ecdh.X25519().NewPublicKey(msgB[1:33])
		if err != nil {
			return nil, bad
		}
		ek, err := mlkem.NewEncapsulationKey768(msgB[33 : 33+mlkem.EncapsulationKeySize768])
		if err != nil {
			return nil, bad
		}
		if ss1, err = x.ECDH(peerX); err != nil {
			return nil, bad
		}
		ss2, ct = ek.Encapsulate()
		if err := writeFrame(rw, append(append([]byte(nil), msgA...), ct...)); err != nil {
			return nil, err
		}
	} else {
		if commit, err = readFrame(rw); err != nil {
			return nil, err
		}
		if len(commit) != commitLen {
			return nil, bad
		}
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		msgB = append([]byte{peerVersion}, x.PublicKey().Bytes()...)
		msgB = append(msgB, dk.EncapsulationKey().Bytes()...)
		msgB = append(msgB, nonce...)
		if err := writeFrame(rw, msgB); err != nil {
			return nil, err
		}
		reveal, err := readFrame(rw)
		if err != nil {
			return nil, err
		}
		if len(reveal) != revealLen {
			return nil, bad
		}
		msgA, ct = reveal[:msgALen], reveal[msgALen:]
		if msgA[0] != peerVersion || !hmac.Equal(peerCommit(msgA), commit) {
			return nil, errors.New("the other client's keys didn't match what it promised")
		}
		peerX, err := ecdh.X25519().NewPublicKey(msgA[1:33])
		if err != nil {
			return nil, bad
		}
		if ss1, err = x.ECDH(peerX); err != nil {
			return nil, bad
		}
		if ss2, err = dk.Decapsulate(ct); err != nil {
			return nil, bad
		}
	}

	th := sha512.New()
	th.Write([]byte("ssh-vault e2e v1"))
	th.Write(sid[:])
	writeLP(th, a)
	writeLP(th, b)
	th.Write(commit)
	th.Write(msgA)
	th.Write(msgB)
	k := &peerKeys{transcript: th.Sum(nil)}
	ctHash := sha512.Sum512(ct)
	k.salt = append(append([]byte(nil), k.transcript...), ctHash[:]...)
	k.secret = append(ss1, ss2...)
	wipe(ss2)
	r := hkdf.New(sha512.New, k.secret, k.salt, []byte("ssh-vault e2e seeds v1"))
	_, _ = io.ReadFull(r, k.a2b[:])
	_, _ = io.ReadFull(r, k.b2a[:])
	return k, nil
}

// peerChains makes the link's hole-3 chain codes from the exchange and
// both fresh hole-1 seeds.
func peerChains(k *peerKeys, holes []byte, a, b string, sid [sessionIDBytes]byte) (a2b, b2a [32]byte) {
	ikm := append(append([]byte(nil), k.secret...), holes...)
	info := "ssh-vault e2e root v1|" + hex.EncodeToString(sid[:]) + "|" + a + "|" + b
	r := hkdf.New(sha512.New, ikm, k.salt, []byte(info))
	root := make([]byte, 64)
	_, _ = io.ReadFull(r, root)
	m := hmac.New(sha512.New, root)
	m.Write([]byte("a2b"))
	copy(a2b[:], m.Sum(nil))
	m = hmac.New(sha512.New, root)
	m.Write([]byte("b2a"))
	copy(b2a[:], m.Sum(nil))
	wipe(root)
	wipe(ikm)
	return
}

// setupPeer runs the exchange and the seed swap over the carried stream,
// then starts the link's own tunnel on it.
func setupPeer(ch *Channel, starts bool, self, peer string, sid [sessionIDBytes]byte, cfg PeerConfig) (*PeerLink, error) {
	if cfg.Sealer == nil {
		return nil, errors.New("the vault is locked")
	}
	// The carried stream has no deadline of its own: a link that doesn't
	// finish setting up in time is closed.
	timer := time.AfterFunc(peerSetupTime, func() { _ = ch.Close() })
	defer timer.Stop()
	a, b := self, peer
	if !starts {
		a, b = peer, self
	}
	k, err := peerExchange(ch, starts, a, b, sid)
	if err != nil {
		return nil, err
	}
	defer k.wipe()

	mine, err := randomSeed()
	if err != nil {
		return nil, err
	}
	defer wipe(mine)
	myKey, theirKey := k.a2b, k.b2a
	if !starts {
		myKey, theirKey = k.b2a, k.a2b
	}
	if err := writeFrame(ch, sealFrame(myKey, 0, mine)); err != nil {
		return nil, err
	}
	f, err := readFrame(ch)
	if err != nil {
		return nil, err
	}
	theirs, err := openFrame(theirKey, 0, f)
	if err != nil || len(theirs) != SeedLen {
		return nil, errors.New("the sealed link failed: the other client's seed didn't open")
	}
	defer wipe(theirs)
	holes := make([]byte, 0, 2*SeedLen)
	if starts {
		holes = append(append(holes, mine...), theirs...)
	} else {
		holes = append(append(holes, theirs...), mine...)
	}
	defer wipe(holes)
	sealed, err := cfg.Sealer.Seal("e2e-holes", holes)
	if err != nil {
		return nil, err
	}
	if !timer.Stop() {
		return nil, errors.New("the sealed link took too long to set up")
	}
	a2b, b2a := peerChains(k, holes, a, b, sid)
	l := &PeerLink{Words: checkWords(k.transcript, "safety", SafetyWordCount), Started: starts, inner: cfg.Opener}
	// The side that starts leads the key changes, like a host does.
	role, policy := roleClient, RekeyPolicy{}
	if starts {
		role, policy = roleHost, cfg.Policy
		if policy.MinBytes == 0 && policy.Every == 0 {
			policy = DefaultTransferPolicy()
		}
	}
	t := newTunnel(role, ch, func(string) { _ = ch.Close() },
		func() ([]byte, error) { return cfg.Sealer.Open("e2e-holes", sealed) },
		holes, b2a, a2b, policy, l.open)
	wipe(a2b[:])
	wipe(b2a[:])
	t.Mode, t.Peer, t.Self, t.SessionID, t.Words = ModeTransfer, peer, self, sid, l.Words
	l.T = t
	t.start()
	return l, nil
}

// Who asks the host which other clients are connected.
func Who(t *Tunnel) ([]string, error) {
	ch, err := t.OpenChannel(WhoKind, nil, 15*time.Second)
	if err != nil {
		return nil, err
	}
	defer ch.Close()
	b, err := io.ReadAll(io.LimitReader(ch, 64*1024))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range strings.Split(string(b), "\n") {
		if n != "" && ValidName(n) == nil && n != t.Self {
			out = append(out, n)
		}
	}
	return out, nil
}

// --- on the host ---

// RelayInfo is one sealed link the host carries.
type RelayInfo struct {
	From, To string
	FromTo   int64 // bytes carried from From to To
	ToFrom   int64
	Started  time.Time
}

type relay struct {
	from, to       string
	fromTo, toFrom atomic.Int64
	started        time.Time
	a, b           *Channel
}

// relayTap, when set (tests only), sees every byte the host carries.
var relayTap func(b []byte)

// Others lists the connected clients other than name.
func (h *Host) Others(name string) []string {
	var out []string
	for _, c := range h.Clients() {
		if c.State == "connected" && c.Name != name {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}

// ServeWho answers a client's WhoKind channel.
func (h *Host) ServeWho(asker string) func(*Channel) {
	names := h.Others(asker)
	return func(ch *Channel) {
		_, _ = ch.Write([]byte(strings.Join(names, "\n")))
		_ = ch.Close()
	}
}

// OpenRelay opens the other end of a sealed link: a channel on the
// target client's tunnel, named for the client that asked.
func (h *Host) OpenRelay(from, to string) (*Channel, error) {
	if from == to {
		return nil, errors.New("a client can't link to itself")
	}
	if h.Tunnel(from) == nil {
		return nil, errors.New(from + " isn't connected")
	}
	t := h.Tunnel(to)
	if t == nil {
		return nil, errors.New(to + " isn't connected")
	}
	h.mu.Lock()
	n := 0
	for _, r := range h.relays {
		if (r.from == from && r.to == to) || (r.from == to && r.to == from) {
			h.mu.Unlock()
			return nil, fmt.Errorf("%s and %s already have a sealed link", from, to)
		}
		if r.from == from || r.to == from {
			n++
		}
	}
	h.mu.Unlock()
	if n >= maxPeerLinks {
		return nil, fmt.Errorf("%s has %d sealed links already", from, n)
	}
	return t.OpenChannel(PeerKind, []byte(from), peerSetupTime)
}

const maxPeerLinks = 8

// Relay carries a sealed link's bytes both ways until either end closes.
// The host holds no key to them; it counts them, nothing more.
func (h *Host) Relay(a, b *Channel, from, to string) {
	r := &relay{from: from, to: to, started: time.Now(), a: a, b: b}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = a.Close()
		_ = b.Close()
		return
	}
	h.relays = append(h.relays, r)
	h.mu.Unlock()
	h.event("RELAY", fmt.Sprintf("Carrying a sealed link from %s to %s", from, to))
	done := make(chan struct{}, 2)
	go func() { carry(b, a, &r.fromTo); done <- struct{}{} }()
	go func() { carry(a, b, &r.toFrom); done <- struct{}{} }()
	<-done
	select { // let the other way finish what it holds
	case <-done:
	case <-time.After(5 * time.Second):
	}
	_ = a.Close()
	_ = b.Close()
	h.mu.Lock()
	for i, x := range h.relays {
		if x == r {
			h.relays = append(h.relays[:i], h.relays[i+1:]...)
			break
		}
	}
	h.mu.Unlock()
	h.event("RELAY", fmt.Sprintf("Sealed link from %s to %s ended after %s and %s",
		from, to, HumanSize(r.fromTo.Load()), HumanSize(r.toFrom.Load())))
}

func carry(dst, src *Channel, n *atomic.Int64) {
	buf := make([]byte, MaxRecord)
	for {
		k, err := src.Read(buf)
		if k > 0 {
			if relayTap != nil {
				relayTap(buf[:k])
			}
			n.Add(int64(k))
			if _, werr := dst.Write(buf[:k]); werr != nil {
				return
			}
		}
		if err != nil {
			_ = dst.CloseWrite()
			return
		}
	}
}

// Relays lists the sealed links this host is carrying.
func (h *Host) Relays() []RelayInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]RelayInfo, 0, len(h.relays))
	for _, r := range h.relays {
		out = append(out, RelayInfo{From: r.from, To: r.to, FromTo: r.fromTo.Load(), ToFrom: r.toFrom.Load(), Started: r.started})
	}
	return out
}

// StopRelays ends every sealed link that involves name ("" for all).
func (h *Host) StopRelays(name string) {
	h.mu.Lock()
	var cs []*Channel
	for _, r := range h.relays {
		if name == "" || r.from == name || r.to == name {
			cs = append(cs, r.a, r.b)
		}
	}
	h.mu.Unlock()
	for _, c := range cs {
		_ = c.Close()
	}
}
