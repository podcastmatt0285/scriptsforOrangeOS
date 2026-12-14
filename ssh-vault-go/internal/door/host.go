package door

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/quic-go/quic-go"
)

// Sealer seals small secrets under a key from this device's Door 1
// passphrase. It fails once the app is locked.
type Sealer interface {
	Seal(label string, plain []byte) ([]byte, error)
	Open(label string, sealed []byte) ([]byte, error)
}

// ErrHoleGone means the host's hole-2 row is no longer in Postgres.
var ErrHoleGone = errors.New("the session's hole-2 row is gone from Postgres")

// Hole2Store keeps the host's hole-2 seed (sealed) for a session.
type Hole2Store interface {
	Put(ctx context.Context, sessionID, mode string, sealed []byte) error
	Get(ctx context.Context, sessionID string) ([]byte, error)
	Delete(ctx context.Context, sessionID string) error
}

// HostConfig is everything a host session needs.
type HostConfig struct {
	Port     int    // UDP port of the gate
	ListenIP string // "" for every address
	Mode     string // ModeTransfer or ModeControl
	Name     string // this host's device name, shown to clients
	CodeTTL  time.Duration
	Policy   RekeyPolicy
	Sealer   Sealer
	Store    Hole2Store
	// Approve is asked after a client pairs, with the check code. It may
	// wait for a person; the client waits up to ApproveWait.
	Approve func(client, words string) bool
	// Opener makes the channel opener for one client.
	Opener func(client string) Opener
	// Event reports gate events for the security log.
	Event func(kind, detail string)
}

// ApproveWait is how long a paired client waits for the host's OK.
const ApproveWait = 3 * time.Minute

const (
	badPerMinute = 20
	ignoreFor    = 10 * time.Minute
	maxCounted   = 4096 // addresses tracked for bad packets at once
	pairingLimit = 30 * time.Second
)

type waitingCode struct {
	name    string
	key     [32]byte
	expires time.Time
}

type pairState struct {
	name     string
	addr     string
	knock    []byte
	answer   []byte
	clientFP [32]byte
	hk       *handshake
	kem      *mlkem.DecapsulationKey768
	created  time.Time
	state    string
	words    string
	tunnel   *Tunnel
	conn     *quic.Conn
}

type ipCount struct {
	start  time.Time
	n      int
	ignore time.Time
}

// ClientInfo is one row of the host's session screen.
type ClientInfo struct {
	Name      string
	State     string
	Expires   time.Time // for a waiting code
	Words     string
	Addr      string
	Sent      int64
	Received  int64
	Rotations int64
}

// Host is an open host session: the gate on its UDP port, the waiting
// codes and the paired clients.
type Host struct {
	cfg       HostConfig
	SessionID [sessionIDBytes]byte
	idHex     string
	Started   time.Time

	udp  *net.UDPConn
	tr   *quic.Transport
	ln   *quic.Listener
	cert tls.Certificate
	fp   [32]byte

	hole1 []byte // this host's hole-1 seed, sealed under Door 1

	mu      sync.Mutex
	waiting map[string]*waitingCode
	paired  map[string]*pairState // by client address
	relays  []*relay              // sealed links between clients
	counts  map[string]*ipCount
	bad     int64
	closed  bool

	ctx    context.Context
	cancel context.CancelFunc
}

// OpenHost opens a session: makes the hole seeds, writes hole 2 to
// Postgres and starts listening on the gate's port.
func OpenHost(cfg HostConfig) (*Host, error) {
	if cfg.Mode != ModeTransfer && cfg.Mode != ModeControl {
		return nil, errors.New("pick File transfer or Remote control")
	}
	if cfg.Sealer == nil || cfg.Store == nil {
		return nil, errors.New("the vault and Postgres are both needed")
	}
	if cfg.CodeTTL <= 0 {
		cfg.CodeTTL = 5 * time.Minute
	}
	if cfg.Policy.MaxBytes == 0 && cfg.Policy.Every == 0 {
		cfg.Policy = DefaultTransferPolicy()
	}
	h := &Host{cfg: cfg, Started: time.Now(), waiting: map[string]*waitingCode{},
		paired: map[string]*pairState{}, counts: map[string]*ipCount{}}
	if _, err := rand.Read(h.SessionID[:]); err != nil {
		return nil, err
	}
	h.idHex = hex.EncodeToString(h.SessionID[:])
	seed1, err := randomSeed()
	if err != nil {
		return nil, err
	}
	if h.hole1, err = cfg.Sealer.Seal("hole1", seed1); err != nil {
		return nil, err
	}
	wipe(seed1)
	seed2, err := randomSeed()
	if err != nil {
		return nil, err
	}
	sealed2, err := cfg.Sealer.Seal("hole2", seed2)
	wipe(seed2)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	err = cfg.Store.Put(ctx, h.idHex, cfg.Mode, sealed2)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("couldn't write the session's hole-2 row to Postgres: %w", err)
	}
	if h.cert, h.fp, err = sessionCert(); err != nil {
		h.dropRow()
		return nil, err
	}
	var ip net.IP
	if cfg.ListenIP != "" {
		ip = net.ParseIP(cfg.ListenIP)
	}
	h.udp, err = net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: cfg.Port})
	if err != nil {
		h.dropRow()
		return nil, fmt.Errorf("couldn't open UDP port %d: %w", cfg.Port, err)
	}
	h.tr = &quic.Transport{Conn: &gateConn{u: h.udp, h: h}}
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{h.cert},
		ClientAuth:   tls.RequireAnyClientCert,
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{alpn},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || !h.expectsFP(sha256.Sum256(raw[0])) {
				return errors.New("unknown client")
			}
			return nil
		},
	}
	h.ln, err = h.tr.Listen(tlsConf, quicConfig())
	if err != nil {
		h.udp.Close()
		h.dropRow()
		return nil, err
	}
	h.ctx, h.cancel = context.WithCancel(context.Background())
	go h.acceptLoop()
	go h.sweep()
	h.event("SESSION", fmt.Sprintf("%s session opened on UDP port %d", modeLabel(cfg.Mode), h.Port()))
	return h, nil
}

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       45 * time.Second,
		KeepAlivePeriod:      10 * time.Second,
	}
}

func modeLabel(m string) string {
	if m == ModeControl {
		return "Remote control"
	}
	return "File transfer"
}

// Mode is the session's mode.
func (h *Host) Mode() string { return h.cfg.Mode }

// Port is the gate's UDP port.
func (h *Host) Port() int { return h.udp.LocalAddr().(*net.UDPAddr).Port }

// ID is the session ID as hex (the hole-2 row's key).
func (h *Host) ID() string { return h.idHex }

func (h *Host) event(kind, detail string) {
	if h.cfg.Event != nil {
		h.cfg.Event(kind, detail)
	}
}

// ValidName says whether a client name is usable.
func ValidName(name string) error {
	if name == "" || len(name) > 40 {
		return errors.New("a client name is 1 to 40 characters")
	}
	for _, r := range name {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_. ", r)) {
			return errors.New("use letters, digits, spaces, dots, dashes and underscores")
		}
	}
	return nil
}

// AddClient makes a one-time code for a client. It works once, until it
// expires.
func (h *Host) AddClient(name string) (string, time.Time, error) {
	name = strings.TrimSpace(name)
	if err := ValidName(name); err != nil {
		return "", time.Time{}, err
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return "", time.Time{}, errors.New("the session is closed")
	}
	if _, ok := h.waiting[name]; ok {
		h.mu.Unlock()
		return "", time.Time{}, fmt.Errorf("%s already has a code waiting", name)
	}
	for _, p := range h.paired {
		if p.name == name {
			h.mu.Unlock()
			return "", time.Time{}, fmt.Errorf("%s is already in this session", name)
		}
	}
	h.mu.Unlock()
	code, err := NewCode()
	if err != nil {
		return "", time.Time{}, err
	}
	key := CodeKey(code)
	exp := time.Now().Add(h.cfg.CodeTTL)
	h.mu.Lock()
	h.waiting[name] = &waitingCode{name: name, key: key, expires: exp}
	h.mu.Unlock()
	h.event("SESSION", "Made a session code for "+name)
	return FormatCode(code), exp, nil
}

// CancelCode drops a waiting code.
func (h *Host) CancelCode(name string) {
	h.mu.Lock()
	if w := h.waiting[name]; w != nil {
		wipe(w.key[:])
		delete(h.waiting, name)
	}
	h.mu.Unlock()
}

// Drop ends one client's part in the session.
func (h *Host) Drop(name string) {
	h.CancelCode(name)
	h.StopRelays(name)
	h.mu.Lock()
	var ts []*Tunnel
	var conns []*quic.Conn
	for _, p := range h.paired {
		if p.name == name {
			if p.tunnel != nil {
				ts = append(ts, p.tunnel)
			} else if p.conn != nil {
				conns = append(conns, p.conn)
			}
		}
	}
	h.mu.Unlock()
	for _, t := range ts {
		t.Close("the host ended your part in the session")
	}
	for _, c := range conns {
		_ = c.CloseWithError(1, "dropped")
	}
}

// Tunnel returns a connected client's tunnel.
func (h *Host) Tunnel(name string) *Tunnel {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.paired {
		if p.name == name && p.tunnel != nil {
			return p.tunnel
		}
	}
	return nil
}

// Clients lists waiting codes and paired clients.
func (h *Host) Clients() []ClientInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []ClientInfo
	for _, w := range h.waiting {
		out = append(out, ClientInfo{Name: w.name, State: "code waiting", Expires: w.expires})
	}
	for _, p := range h.paired {
		ci := ClientInfo{Name: p.name, State: p.state, Words: p.words, Addr: p.addr}
		if p.tunnel != nil {
			ci.Sent, ci.Received, ci.Rotations = p.tunnel.Sent.Load(), p.tunnel.Received.Load(), p.tunnel.Rotations.Load()
		}
		out = append(out, ci)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// BadPackets is how many packets the gate ignored.
func (h *Host) BadPackets() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.bad
}

// Close ends the session for everyone, wipes the keys and deletes the
// hole-2 row.
func (h *Host) Close(reason string) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	var ts []*Tunnel
	for _, p := range h.paired {
		if p.tunnel != nil {
			ts = append(ts, p.tunnel)
		}
	}
	for _, w := range h.waiting {
		wipe(w.key[:])
	}
	h.waiting = map[string]*waitingCode{}
	h.mu.Unlock()
	for _, t := range ts {
		t.Close(reason)
	}
	time.Sleep(200 * time.Millisecond)
	h.cancel()
	_ = h.ln.Close()
	_ = h.tr.Close()
	_ = h.udp.Close()
	h.dropRow()
	wipe(h.hole1)
	h.event("SESSION", "Session closed: "+reason)
}

func (h *Host) dropRow() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = h.cfg.Store.Delete(ctx, h.idHex)
}

// holes reads hole 1 (this host's and the client's) and hole 2 again.
func (h *Host) holes(clientHole1 []byte) ([]byte, error) {
	mine, err := h.cfg.Sealer.Open("hole1", h.hole1)
	if err != nil {
		return nil, err
	}
	defer wipe(mine)
	c1, err := h.cfg.Sealer.Open("hole1-peer", clientHole1)
	if err != nil {
		return nil, err
	}
	defer wipe(c1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sealed2, err := h.cfg.Store.Get(ctx, h.idHex)
	if err != nil {
		return nil, err
	}
	h2, err := h.cfg.Sealer.Open("hole2", sealed2)
	if err != nil {
		return nil, err
	}
	defer wipe(h2)
	out := make([]byte, 0, 3*SeedLen)
	out = append(out, c1...)
	out = append(out, mine...)
	return append(out, h2...), nil
}

func (h *Host) expectsFP(fp [32]byte) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range h.paired {
		if p.clientFP == fp && p.conn == nil {
			return true
		}
	}
	return false
}

// sweep drops expired codes and pairings that never finished.
func (h *Host) sweep() {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for {
		select {
		case <-h.ctx.Done():
			return
		case <-tk.C:
		}
		now := time.Now()
		h.mu.Lock()
		for n, w := range h.waiting {
			if now.After(w.expires) {
				wipe(w.key[:])
				delete(h.waiting, n)
				go h.event("SESSION", "Code for "+n+" expired unused")
			}
		}
		for a, p := range h.paired {
			if p.conn == nil && now.Sub(p.created) > pairingLimit {
				delete(h.paired, a)
			}
		}
		h.pruneCounts(now)
		h.mu.Unlock()
	}
}

// pruneCounts forgets addresses whose minute is over and that aren't being
// ignored, so a flood from many addresses can't grow memory without end.
// h.mu must be held.
func (h *Host) pruneCounts(now time.Time) {
	for ip, c := range h.counts {
		if now.Sub(c.start) > time.Minute && !now.Before(c.ignore) {
			delete(h.counts, ip)
		}
	}
}

// --- the gate ---

// gateConn sits between the UDP socket and QUIC. QUIC only ever sees
// packets from an address that knocked with a waiting code; everything
// else is either a knock or silently dropped.
//
// It deliberately offers only the plain net.PacketConn methods: if QUIC saw
// the UDP socket's batched read calls it would read past the gate.
type gateConn struct {
	u *net.UDPConn
	h *Host
}

func (g *gateConn) WriteTo(p []byte, a net.Addr) (int, error) { return g.u.WriteTo(p, a) }
func (g *gateConn) Close() error                              { return g.u.Close() }
func (g *gateConn) LocalAddr() net.Addr                       { return g.u.LocalAddr() }
func (g *gateConn) SetDeadline(t time.Time) error             { return g.u.SetDeadline(t) }
func (g *gateConn) SetReadDeadline(t time.Time) error         { return g.u.SetReadDeadline(t) }
func (g *gateConn) SetWriteDeadline(t time.Time) error        { return g.u.SetWriteDeadline(t) }
func (g *gateConn) SetReadBuffer(n int) error                 { return g.u.SetReadBuffer(n) }
func (g *gateConn) SetWriteBuffer(n int) error                { return g.u.SetWriteBuffer(n) }

func (g *gateConn) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := make([]byte, 2048)
	for {
		n, addr, err := g.u.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		if out, ok := g.h.packet(buf[:n], addr); ok {
			return copy(p, out), addr, nil
		}
	}
}

// packet decides what to do with one datagram. It returns true for a
// packet QUIC should see.
func (h *Host) packet(b []byte, addr *net.UDPAddr) ([]byte, bool) {
	key := addr.String()
	h.mu.Lock()
	p := h.paired[key]
	h.mu.Unlock()
	if p != nil {
		if len(b) == KnockSize && bytes.Equal(b, p.knock) && p.conn == nil {
			// The client didn't get our answer; send the same one again.
			_, _ = h.udp.WriteToUDP(p.answer, addr)
			return nil, false
		}
		return b, true
	}
	ip := addr.IP.String()
	if h.ignored(ip) {
		return nil, false
	}
	if len(b) != KnockSize || !h.knock(b, addr) {
		h.strike(ip)
	}
	return nil, false
}

func (h *Host) ignored(ip string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := h.counts[ip]
	return c != nil && time.Now().Before(c.ignore)
}

func (h *Host) strike(ip string) {
	h.mu.Lock()
	h.bad++
	c := h.counts[ip]
	now := time.Now()
	if c == nil && len(h.counts) >= maxCounted {
		h.mu.Unlock()
		return // too many addresses at once; their packets are dropped anyway
	}
	if c == nil || now.Sub(c.start) > time.Minute {
		c = &ipCount{start: now}
		h.counts[ip] = c
	}
	c.n++
	hit := c.n == badPerMinute+1
	if hit {
		c.ignore = now.Add(ignoreFor)
	}
	h.mu.Unlock()
	if hit {
		h.event("GATE", fmt.Sprintf("Ignoring %s for 10 minutes after %d bad packets in a minute", ip, badPerMinute+1))
	}
}

// knock tries a 512-byte packet against every waiting code.
func (h *Host) knock(b []byte, addr *net.UDPAddr) bool {
	now := time.Now()
	h.mu.Lock()
	cands := make([]*waitingCode, 0, len(h.waiting))
	for _, w := range h.waiting {
		if now.Before(w.expires) {
			cands = append(cands, w)
		}
	}
	h.mu.Unlock()
	for _, w := range cands {
		hs, fp, ok := openKnock(b, w.key)
		if !ok {
			continue
		}
		h.mu.Lock()
		if h.waiting[w.name] != w || h.closed {
			h.mu.Unlock()
			return false // spent a moment ago
		}
		delete(h.waiting, w.name) // the code is spent now
		h.mu.Unlock()
		wipe(w.key[:])
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return true
		}
		hl := &hello{Mode: h.cfg.Mode, SessionID: h.SessionID, HostFP: h.fp,
			KEMKey: dk.EncapsulationKey().Bytes(), ClientName: w.name, HostName: h.cfg.Name}
		answer, hk, err := hostAnswer(hs, hl)
		if err != nil {
			return true
		}
		h.mu.Lock()
		h.paired[addr.String()] = &pairState{name: w.name, addr: addr.String(), knock: append([]byte(nil), b...),
			answer: answer, clientFP: fp, hk: hk, kem: dk, created: time.Now(), state: "pairing"}
		h.mu.Unlock()
		_, _ = h.udp.WriteToUDP(answer, addr)
		h.event("GATE", fmt.Sprintf("Knock with %s's code from %s", w.name, addr.IP))
		return true
	}
	return false
}

func (h *Host) acceptLoop() {
	for {
		conn, err := h.ln.Accept(h.ctx)
		if err != nil {
			return
		}
		go h.serve(conn)
	}
}

func (h *Host) serve(conn *quic.Conn) {
	addr := conn.RemoteAddr().String()
	h.mu.Lock()
	p := h.paired[addr]
	ok := p != nil && p.conn == nil
	if ok {
		p.conn = conn
	}
	h.mu.Unlock()
	if !ok {
		_ = conn.CloseWithError(1, "")
		return
	}
	certs := conn.ConnectionState().TLS.PeerCertificates
	if len(certs) == 0 || sha256.Sum256(certs[0].Raw) != p.clientFP {
		h.forget(addr, conn, "")
		return
	}
	t, err := h.pair(conn, p)
	if err != nil {
		h.event("SESSION", fmt.Sprintf("Pairing with %s failed: %v", p.name, err))
		h.forget(addr, conn, err.Error())
		return
	}
	h.mu.Lock()
	p.tunnel, p.state = t, "connected"
	h.mu.Unlock()
	h.event("SESSION", fmt.Sprintf("%s joined the %s session from %s", p.name, strings.ToLower(modeLabel(h.cfg.Mode)), conn.RemoteAddr()))
	go func() {
		<-t.Done()
		if h.ctx.Err() == nil { // the whole session closing says so itself
			msg := p.name + " left the session"
			if r := t.EndReason(); r != "" {
				msg += ": " + r
			}
			h.event("SESSION", msg)
		}
		h.forget(addr, conn, "")
	}()
}

func (h *Host) forget(addr string, conn *quic.Conn, reason string) {
	h.mu.Lock()
	if p := h.paired[addr]; p != nil && p.conn == conn {
		delete(h.paired, addr)
	}
	h.mu.Unlock()
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = conn.CloseWithError(0, reason)
	}()
}

func (h *Host) pair(conn *quic.Conn, p *pairState) (*Tunnel, error) {
	ctx, cancel := context.WithTimeout(h.ctx, 15*time.Second)
	st, err := conn.AcceptStream(ctx)
	cancel()
	if err != nil {
		return nil, err
	}
	_ = st.SetReadDeadline(time.Now().Add(15 * time.Second))
	f, err := readFrame(st)
	if err != nil {
		return nil, err
	}
	ct, err := p.hk.c2h.Decrypt(nil, nil, f)
	if err != nil || len(ct) != mlkem.CiphertextSize768 {
		return nil, errors.New("bad key exchange")
	}
	ss, err := p.kem.Decapsulate(ct)
	if err != nil {
		return nil, errors.New("bad key exchange")
	}
	pr := derivePairing(p.hk, ct, ss)
	wipe(ss)
	defer wipe(pr.kemSecret)
	if f, err = readFrame(st); err != nil {
		return nil, err
	}
	c1, err := openFrame(pr.c2h, 0, f)
	if err != nil || len(c1) != SeedLen {
		return nil, errors.New("pairing failed")
	}
	c1sealed, err := h.cfg.Sealer.Seal("hole1-peer", c1)
	if err != nil {
		return nil, err
	}
	mine, err := h.cfg.Sealer.Open("hole1", h.hole1)
	if err != nil {
		return nil, err
	}
	err = writeFrame(st, sealFrame(pr.h2c, 0, mine))
	wipe(mine)
	if err != nil {
		return nil, err
	}
	words := checkWords(pr.transcript, "pair", 3)
	h.mu.Lock()
	p.state, p.words = "waiting for your OK", words
	h.mu.Unlock()
	h.event("SESSION", fmt.Sprintf("%s paired; check code %q", p.name, words))

	_ = st.SetReadDeadline(time.Time{})
	approved := make(chan bool, 1)
	go func() {
		ok := false
		if h.cfg.Approve != nil {
			ok = h.cfg.Approve(p.name, words)
		}
		approved <- ok
	}()
	var yes bool
	select {
	case yes = <-approved:
	case <-time.After(ApproveWait):
	case <-conn.Context().Done():
		return nil, errors.New("the client left before you answered")
	}
	if !yes {
		_ = writeFrame(st, sealFrame(pr.h2c, 1, []byte("\x00declined by the host")))
		return nil, errors.New("not approved")
	}
	holes, err := h.holes(c1sealed)
	if err != nil {
		return nil, err
	}
	defer wipe(holes)
	if err := writeFrame(st, sealFrame(pr.h2c, 1, append([]byte{1}, holes[2*SeedLen:]...))); err != nil {
		return nil, err
	}
	c2h, h2c := rootChains(p.hk, pr, holes, h.cfg.Mode, h.SessionID, p.name)
	var opener Opener
	if h.cfg.Opener != nil {
		opener = h.cfg.Opener(p.name)
	}
	t := newTunnel(roleHost, st, func(reason string) {
		go func() {
			time.Sleep(300 * time.Millisecond)
			_ = conn.CloseWithError(0, reason)
		}()
	}, func() ([]byte, error) { return h.holes(c1sealed) }, holes, c2h, h2c, h.cfg.Policy, opener)
	wipe(c2h[:])
	wipe(h2c[:])
	t.Mode, t.Peer, t.Self, t.SessionID, t.Words = h.cfg.Mode, p.name, h.cfg.Name, h.SessionID, words
	p.hk, p.kem = nil, nil
	t.start()
	return t, nil
}

// sessionCert makes a fresh self-signed certificate for QUIC's TLS 1.3.
// Its fingerprint is checked inside the pairing, so no CA is involved.
func sessionCert() (tls.Certificate, [32]byte, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "ssh-vault session"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, sha256.Sum256(der), nil
}
