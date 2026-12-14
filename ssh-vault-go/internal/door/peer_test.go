package door

import (
	"bytes"
	"context"
	"crypto/sha512"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testSID() (sid [sessionIDBytes]byte) {
	copy(sid[:], "0123456789abcdef")
	return
}

func runExchange(t *testing.T, a, b net.Conn, an, bn string) (*peerKeys, *peerKeys) {
	t.Helper()
	type res struct {
		k   *peerKeys
		err error
	}
	rb := make(chan res, 1)
	go func() {
		k, err := peerExchange(b, false, an, bn, testSID())
		rb <- res{k, err}
	}()
	ka, err := peerExchange(a, true, an, bn, testSID())
	if err != nil {
		t.Fatal(err)
	}
	r := <-rb
	if r.err != nil {
		t.Fatal(r.err)
	}
	return ka, r.k
}

func TestPeerExchangeAgrees(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ka, kb := runExchange(t, a, b, "phone", "laptop")
	wa, wb := checkWords(ka.transcript, "safety", 5), checkWords(kb.transcript, "safety", 5)
	if wa != wb || len(strings.Fields(wa)) != 5 {
		t.Fatalf("safety words differ: %q %q", wa, wb)
	}
	if ka.a2b != kb.a2b || ka.b2a != kb.b2a || !bytes.Equal(ka.secret, kb.secret) || ka.a2b == ka.b2a {
		t.Fatal("keys differ")
	}
}

// A host in the middle runs one exchange with each client. Each side then
// holds keys the host knows, but the words on the two screens differ.
func TestPeerExchangeHostInTheMiddle(t *testing.T) {
	a, m1 := net.Pipe()
	m2, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	defer m1.Close()
	defer m2.Close()
	var ka, kb *peerKeys
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ka, _ = runExchange(t, a, m1, "phone", "laptop") }()
	go func() { defer wg.Done(); _, kb = runExchange(t, m2, b, "phone", "laptop") }()
	wg.Wait()
	if ka == nil || kb == nil {
		t.Fatal("exchange failed")
	}
	if checkWords(ka.transcript, "safety", 5) == checkWords(kb.transcript, "safety", 5) {
		t.Fatal("a host in the middle got matching safety words")
	}
	// Names the host swaps or invents change the words too.
	c, d := net.Pipe()
	defer c.Close()
	defer d.Close()
	errc := make(chan error, 1)
	var kd *peerKeys
	go func() {
		var err error
		kd, err = peerExchange(d, false, "mallory", "laptop", testSID())
		errc <- err
	}()
	kc, err := peerExchange(c, true, "phone", "laptop", testSID())
	if err != nil || <-errc != nil {
		t.Fatal(err)
	}
	if checkWords(kc.transcript, "safety", 5) == checkWords(kd.transcript, "safety", 5) {
		t.Fatal("different names gave the same words")
	}
}

// The side that starts must reveal exactly the keys it committed to, so a
// host can't pick them after seeing the other side's.
func TestPeerExchangeHoldsToCommit(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	errc := make(chan error, 1)
	go func() {
		_, err := peerExchange(b, false, "phone", "laptop", testSID())
		errc <- err
	}()
	commit := sha512.Sum512([]byte("not the keys"))
	if err := writeFrame(a, commit[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := readFrame(a); err != nil {
		t.Fatal(err)
	}
	reveal := make([]byte, revealLen)
	reveal[0] = peerVersion
	go func() { _ = writeFrame(a, reveal) }()
	if err := <-errc; err == nil || !strings.Contains(err.Error(), "promised") {
		t.Fatalf("a broken commit gave %v", err)
	}
}

func TestPeerLinkThroughHost(t *testing.T) {
	var tapMu sync.Mutex
	var tapped []byte
	relayTap = func(b []byte) {
		tapMu.Lock()
		tapped = append(tapped, b...)
		tapMu.Unlock()
	}
	defer func() { relayTap = nil }()

	var h *Host
	h, _ = openTestHost(t, func(string, string) bool { return true }, func(client string) Opener {
		return func(kind string, meta []byte) (func(*Channel), string) {
			switch kind {
			case WhoKind:
				return h.ServeWho(client), ""
			case PeerKind:
				b, err := h.OpenRelay(client, string(meta))
				if err != nil {
					return nil, err.Error()
				}
				return func(a *Channel) { h.Relay(a, b, client, string(meta)) }, ""
			}
			return nil, "no"
		}
	})
	dest := t.TempDir()
	received := make(chan string, 4)
	accepted := make(chan *PeerLink, 1)
	join := func(name string, accept bool) *Tunnel {
		code, _, err := h.AddClient(name)
		if err != nil {
			t.Fatal(err)
		}
		var self atomic.Pointer[Tunnel]
		sealer := newSealer()
		opener := func(kind string, meta []byte) (func(*Channel), string) {
			if kind != PeerKind || !accept {
				return nil, "no"
			}
			return func(ch *Channel) {
				l, err := AcceptPeer(ch, self.Load(), string(meta), PeerConfig{Sealer: sealer,
					Opener: receiverOpener(dest, received)})
				if err != nil {
					t.Error(err)
					return
				}
				accepted <- l
			}, ""
		}
		tun, err := Join(context.Background(), JoinConfig{Addr: net.JoinHostPort("127.0.0.1", itoa(h.Port())),
			Code: code, Sealer: sealer, Opener: opener})
		if err != nil {
			t.Fatal(err)
		}
		self.Store(tun)
		t.Cleanup(func() { tun.Close("test over") })
		return tun
	}
	phone := join("phone", false)
	laptop := join("laptop", true)

	who, err := Who(phone)
	if err != nil || len(who) != 1 || who[0] != "laptop" {
		t.Fatalf("who: %v %v", who, err)
	}
	if _, err := DialPeer(phone, "phone", PeerConfig{Sealer: newSealer()}); err == nil {
		t.Fatal("linked to itself")
	}
	if _, err := DialPeer(phone, "nobody", PeerConfig{Sealer: newSealer()}); err == nil {
		t.Fatal("linked to a client that isn't there")
	}
	pl, err := DialPeer(phone, "laptop", PeerConfig{Sealer: newSealer(),
		Policy: RekeyPolicy{MinBytes: 1 << 20, MaxBytes: 1 << 20, Every: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	var ll *PeerLink
	select {
	case ll = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("laptop never got the link")
	}
	if pl.Words != ll.Words || len(strings.Fields(pl.Words)) != SafetyWordCount {
		t.Fatalf("safety words differ: %q %q", pl.Words, ll.Words)
	}
	if pl.T.Peer != "laptop" || ll.T.Peer != "phone" || !pl.Started || ll.Started {
		t.Fatal("names or roles are wrong")
	}
	if _, err := DialPeer(phone, "laptop", PeerConfig{Sealer: newSealer()}); err == nil {
		t.Fatal("a second link to the same client opened")
	}
	if len(h.Relays()) != 1 {
		t.Fatalf("relays: %v", h.Relays())
	}

	src := t.TempDir()
	marker := []byte("THE-HOST-MUST-NOT-SEE-THIS-")
	data := bytes.Repeat(marker, (3<<20)/len(marker))
	f := filepath.Join(src, "secret.bin")
	if err := os.WriteFile(f, data, 0o600); err != nil {
		t.Fatal(err)
	}
	// Nothing moves until the words are confirmed on both sides.
	if _, err := pl.SendItem(f, nil); !errors.Is(err, ErrWordsNotConfirmed) {
		t.Fatalf("send before confirming: %v", err)
	}
	peerOK := make(chan struct{}, 1)
	pl.SetOnPeerConfirmed(func() { peerOK <- struct{}{} })
	if err := pl.Confirm(); err != nil {
		t.Fatal(err)
	}
	if _, err := pl.SendItem(f, nil); err == nil || !strings.Contains(err.Error(), "aren't confirmed on laptop") {
		t.Fatalf("send before the other side confirmed: %v", err)
	}
	if err := ll.Confirm(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-peerOK:
	case <-time.After(5 * time.Second):
		t.Fatal("phone never heard laptop confirm")
	}
	if s, p := pl.Confirmed(); !s || !p {
		t.Fatal("phone's link isn't confirmed both ways")
	}
	name, err := pl.SendItem(f, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-received:
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, data) || filepath.Base(p) != name {
			t.Fatalf("received %s (%v), name %s", p, err, name)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("transfer timed out")
	}
	if pl.T.Rotations.Load() < 2 || ll.T.Rotations.Load() < 2 {
		t.Fatalf("link rotations %d %d", pl.T.Rotations.Load(), ll.T.Rotations.Load())
	}
	r := h.Relays()
	if len(r) != 1 || r[0].From != "phone" || r[0].To != "laptop" || r[0].FromTo < int64(len(data)) {
		t.Fatalf("relays: %+v", r)
	}
	tapMu.Lock()
	seen := bytes.Contains(tapped, marker[:16])
	n := len(tapped)
	tapMu.Unlock()
	if seen || n < len(data) {
		t.Fatalf("the host read the file (%v) or carried too little (%d)", seen, n)
	}
	// Ending laptop's part ends the link on phone.
	h.Drop("laptop")
	select {
	case <-pl.T.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the link outlived laptop's part in the session")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(h.Relays()) > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if len(h.Relays()) != 0 {
		t.Fatal("the host still lists the relay")
	}
	if laptop.Err() == nil && !isDone(laptop) {
		t.Fatal("laptop is still in the session")
	}
}

func isDone(t *Tunnel) bool {
	select {
	case <-t.Done():
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}

// Locking the app on one side ends the link at its next key change.
func TestPeerLinkEndsWhenLocked(t *testing.T) {
	sa, sb := newSealer(), newSealer()
	got := make(chan *PeerLink, 1)
	var outer atomic.Pointer[Tunnel]
	opener := func(kind string, meta []byte) (func(*Channel), string) {
		return func(ch *Channel) {
			l, err := AcceptPeer(ch, outer.Load(), string(meta), PeerConfig{Sealer: sb})
			if err != nil {
				t.Error(err)
				return
			}
			got <- l
		}, ""
	}
	host, cli, done, _ := tunnelPair(t, RekeyPolicy{MinBytes: 64 << 20, MaxBytes: 64 << 20, Every: time.Hour}, opener)
	defer done()
	host.Self, cli.Self = "laptop", "phone"
	outer.Store(host)
	ch, err := cli.OpenChannel(PeerKind, []byte("phone"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	pl, err := setupPeer(ch, true, "phone", "laptop", cli.SessionID, PeerConfig{Sealer: sa,
		Policy: RekeyPolicy{MinBytes: 64 << 20, MaxBytes: 64 << 20, Every: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	ll := <-got
	if pl.Words != ll.Words {
		t.Fatal("safety words differ")
	}
	sb.mu.Lock()
	sb.locked = true
	sb.mu.Unlock()
	if err := pl.T.Rotate(); err != nil {
		t.Fatal(err)
	}
	for _, l := range []*PeerLink{pl, ll} {
		select {
		case <-l.T.Done():
		case <-time.After(10 * time.Second):
			t.Fatal("the link survived a locked app")
		}
	}
	// The outer tunnel carried it and is still open.
	select {
	case <-cli.Done():
		t.Fatal("the outer tunnel ended with the link")
	default:
	}
}
