package door

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// Record kinds. All look the same from outside: the kind is inside the
// sealed record.
const (
	kKeepAlive   = 0x01
	kClose       = 0x02
	kRekeyStart  = 0x03
	kRekeyReply  = 0x04
	kRekeySwitch = 0x05
	kOpen        = 0x10
	kOpenOK      = 0x11
	kOpenFail    = 0x12
	kData        = 0x13
	kWindow      = 0x14
	kEOF         = 0x15
	kCloseCh     = 0x16
)

const (
	roleHost   = 1
	roleClient = 2

	chanWindow     = 64 // records in flight per channel
	keepAliveEvery = 15 * time.Second
	rekeyTimeout   = 30 * time.Second
	maxChannels    = 64
)

// RekeyPolicy says when the host mixes a fresh exchange into hole 3.
type RekeyPolicy struct {
	// MinBytes and MaxBytes: after a random amount of data in this range
	// (both directions together), picked fresh each time.
	MinBytes, MaxBytes int64
	// Every: at least this often, whatever the data.
	Every time.Duration
}

// DefaultTransferPolicy is Door 2's: 8 to 32 MiB, at least every 2 minutes.
func DefaultTransferPolicy() RekeyPolicy {
	return RekeyPolicy{MinBytes: 8 << 20, MaxBytes: 32 << 20, Every: 2 * time.Minute}
}

func (p RekeyPolicy) next() int64 {
	lo, hi := p.MinBytes, p.MaxBytes
	if lo < 1<<20 {
		lo = 1 << 20
	}
	if hi < lo {
		hi = lo
	}
	if hi == lo {
		return lo
	}
	return lo + mrand.Int64N(hi-lo+1)
}

// HoleSource gives the current hole-1 and hole-2 seeds as one byte string.
// It is read again at every rotation: it fails when the app is locked or
// the host's hole-2 row is gone, and then the session ends.
type HoleSource func() ([]byte, error)

// Opener decides on a channel the other side wants to open. It runs in its
// own goroutine, so it may wait for a person to answer. Returning a nil
// serve function refuses with msg.
type Opener func(kind string, meta []byte) (serve func(ch *Channel), msg string)

// Tunnel is one paired session between a host and a client: one QUIC
// stream carrying records, each sealed under its own hole-3 key.
type Tunnel struct {
	role      int
	Mode      string
	Peer      string // the other side's name
	Self      string // this side's name in the session
	SessionID [sessionIDBytes]byte
	Words     string // the check code both screens showed

	rw     io.ReadWriter
	closer func(reason string)
	holes  HoleSource
	policy RekeyPolicy
	opener Opener

	wmu       sync.Mutex
	send      chain
	sendHoles []byte

	recv      chain // only the read loop touches recv and recvHoles
	recvHoles []byte

	// rekey state
	rkmu       sync.Mutex
	rkPending  bool
	rkStarted  time.Time
	rkX        *ecdh.PrivateKey
	rkKEM      *mlkem.DecapsulationKey768
	rkHoles    []byte
	rkClientIn []([]byte) // client: secrets waiting for the host's switch
	lastRekey  time.Time
	rkBytes    atomic.Int64 // bytes since the last rotation
	rkTarget   atomic.Int64

	Sent, Received atomic.Int64
	Rotations      atomic.Int64
	lastSend       atomic.Int64 // unix nano

	cmu    sync.Mutex
	chans  map[uint32]*Channel
	nextID uint32

	kick     chan struct{} // the data threshold was reached
	ctrlq    chan ctrlRec  // refusals from the read loop, sent by ctrlLoop
	done     chan struct{}
	once     sync.Once
	errMu    sync.Mutex
	closeErr error
	// onClose runs once when the tunnel ends, with the reason; see
	// SetOnClose. ended and endReason are set once it has ended. All
	// three are guarded by errMu.
	onClose   func(reason string)
	ended     bool
	endReason string
}

func newTunnel(role int, rw io.ReadWriter, closer func(string), holes HoleSource, initial []byte,
	c2h, h2c [32]byte, policy RekeyPolicy, opener Opener) *Tunnel {
	t := &Tunnel{role: role, rw: rw, closer: closer, holes: holes, policy: policy, opener: opener,
		chans: map[uint32]*Channel{}, done: make(chan struct{}), kick: make(chan struct{}, 1),
		ctrlq: make(chan ctrlRec, maxQueued), lastRekey: time.Now()}
	if role == roleHost {
		t.send.code, t.recv.code = h2c, c2h
		t.nextID = 2
	} else {
		t.send.code, t.recv.code = c2h, h2c
		t.nextID = 1
	}
	t.sendHoles = append([]byte(nil), initial...)
	t.recvHoles = append([]byte(nil), initial...)
	t.rkTarget.Store(policy.next())
	t.lastSend.Store(time.Now().UnixNano())
	return t
}

func (t *Tunnel) start() {
	go t.readLoop()
	go t.ticker()
	go t.ctrlLoop()
}

// ctrlRec is a record the read loop wants sent. The read loop never writes
// a refusal itself: if both sides did that at once while neither read, the
// session would stall for good.
type ctrlRec struct {
	kind byte
	id   uint32
	body []byte
}

// maxQueued is how many refusals may wait to be sent. A device that sends
// more requests than that faster than they can be refused ends the session.
const maxQueued = 64

func (t *Tunnel) ctrlLoop() {
	for {
		select {
		case <-t.done:
			return
		case r := <-t.ctrlq:
			if t.write(r.kind, r.id, r.body) != nil {
				return
			}
		}
	}
}

// queue hands a record to ctrlLoop without waiting.
func (t *Tunnel) queue(kind byte, id uint32, body []byte) {
	select {
	case t.ctrlq <- ctrlRec{kind, id, body}:
	default:
		go t.fail(errors.New("the other side sent too many requests at once"))
	}
}

// Done is closed when the tunnel ends.
func (t *Tunnel) Done() <-chan struct{} { return t.done }

// Err is why the tunnel ended (nil while open or after a normal close).
func (t *Tunnel) Err() error {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.closeErr
}

// EndReason is why the tunnel ended, or "" while it is still open.
func (t *Tunnel) EndReason() string {
	t.errMu.Lock()
	defer t.errMu.Unlock()
	return t.endReason
}

// closeWait is how long Close waits to tell the other side before it ends
// the session anyway, so a device that stopped reading can't hold it open.
const closeWait = 2 * time.Second

// Close ends the session on both sides and wipes every key. It returns
// within about closeWait even if the other side has stopped reading.
func (t *Tunnel) Close(reason string) {
	sent := make(chan struct{})
	go func() {
		_ = t.write(kClose, 0, []byte(reason))
		close(sent)
	}()
	select {
	case <-sent:
	case <-t.done:
	case <-time.After(closeWait):
	}
	t.shutdown(nil, reason)
}

func (t *Tunnel) shutdown(err error, reason string) {
	t.once.Do(func() {
		if reason == "" && err != nil {
			reason = err.Error()
		}
		t.errMu.Lock()
		t.closeErr = err
		t.ended, t.endReason = true, reason
		onClose := t.onClose
		t.onClose = nil
		t.errMu.Unlock()
		close(t.done)
		t.cmu.Lock()
		for _, c := range t.chans {
			c.abort(errors.New("session closed"))
		}
		t.cmu.Unlock()
		if t.closer != nil {
			t.closer(reason)
		}
		t.wmu.Lock()
		t.send.wipe()
		wipe(t.sendHoles)
		t.wmu.Unlock()
		t.rkmu.Lock()
		wipe(t.rkHoles)
		for _, s := range t.rkClientIn {
			wipe(s)
		}
		t.rkX, t.rkKEM, t.rkClientIn = nil, nil, nil
		t.rkmu.Unlock()
		if onClose != nil {
			onClose(reason)
		}
	})
}

// SetOnClose sets what runs once the tunnel ends, with the reason. If it
// has ended already, f runs now.
func (t *Tunnel) SetOnClose(f func(reason string)) {
	t.errMu.Lock()
	if !t.ended {
		t.onClose = f
		t.errMu.Unlock()
		return
	}
	reason := t.endReason
	t.errMu.Unlock()
	f(reason)
}

func (t *Tunnel) fail(err error) { t.shutdown(err, err.Error()) }

// write seals and sends one record under the send chain.
func (t *Tunnel) write(kind byte, id uint32, body []byte) error {
	t.wmu.Lock()
	defer t.wmu.Unlock()
	return t.writeLocked(kind, id, body)
}

func (t *Tunnel) writeLocked(kind byte, id uint32, body []byte) error {
	select {
	case <-t.done:
		return errors.New("session closed")
	default:
	}
	plain := make([]byte, 5, 5+len(body))
	plain[0] = kind
	binary.BigEndian.PutUint32(plain[1:], id)
	plain = append(plain, body...)
	rec, err := sealRecord(&t.send, t.sendHoles, plain)
	wipe(plain)
	if err != nil {
		return err
	}
	if _, err := t.rw.Write(rec); err != nil {
		go t.fail(fmt.Errorf("connection lost: %w", err))
		return err
	}
	t.Sent.Add(int64(len(rec)))
	t.count(int64(len(rec)))
	t.lastSend.Store(time.Now().UnixNano())
	return nil
}

// count adds to the data since the last rotation and, on the host, wakes
// the rotation loop as soon as the threshold is crossed.
func (t *Tunnel) count(n int64) {
	if t.rkBytes.Add(n) >= t.rkTarget.Load() && t.role == roleHost {
		select {
		case t.kick <- struct{}{}:
		default:
		}
	}
}

func (t *Tunnel) readLoop() {
	for {
		plain, err := readRecord(t.rw, &t.recv, t.recvHoles)
		if err != nil {
			select {
			case <-t.done:
				return
			default:
			}
			if errors.Is(err, ErrProof) {
				t.fail(err)
			} else {
				t.fail(fmt.Errorf("connection lost: %w", err))
			}
			return
		}
		t.Received.Add(int64(len(plain) + recOverhead))
		t.count(int64(len(plain) + recOverhead))
		if len(plain) < 5 {
			t.fail(ErrProof)
			return
		}
		kind, id, body := plain[0], binary.BigEndian.Uint32(plain[1:5]), plain[5:]
		if err := t.dispatch(kind, id, body); err != nil {
			t.fail(err)
			return
		}
	}
}

func (t *Tunnel) dispatch(kind byte, id uint32, body []byte) error {
	switch kind {
	case kKeepAlive:
	case kClose:
		reason := string(body)
		if reason == "" {
			reason = "closed by " + t.Peer
		}
		t.shutdown(nil, reason)
	case kRekeyStart:
		return t.onRekeyStart(body)
	case kRekeyReply:
		return t.onRekeyReply(body)
	case kRekeySwitch:
		return t.onRekeySwitch()
	case kOpen:
		t.onOpen(id, body)
	case kOpenOK, kOpenFail, kData, kWindow, kEOF, kCloseCh:
		t.cmu.Lock()
		c := t.chans[id]
		t.cmu.Unlock()
		if c == nil {
			return nil // late record for a channel already gone
		}
		return c.handle(kind, body)
	default:
		return fmt.Errorf("unknown record kind %d", kind)
	}
	return nil
}

func (t *Tunnel) ticker() {
	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tk.C:
		case <-t.kick:
		}
		if time.Since(time.Unix(0, t.lastSend.Load())) >= keepAliveEvery {
			_ = t.write(kKeepAlive, 0, nil)
		}
		if t.role != roleHost {
			continue
		}
		t.rkmu.Lock()
		pending, started, last := t.rkPending, t.rkStarted, t.lastRekey
		t.rkmu.Unlock()
		if pending {
			if time.Since(started) > rekeyTimeout {
				t.fail(errors.New("the other side didn't answer a key rotation"))
				return
			}
			continue
		}
		if t.rkBytes.Load() >= t.rkTarget.Load() || (t.policy.Every > 0 && time.Since(last) >= t.policy.Every) {
			if err := t.startRekey(); err != nil {
				t.fail(err)
				return
			}
		}
	}
}

// Rotate starts a fresh exchange now (host only).
func (t *Tunnel) Rotate() error {
	if t.role != roleHost {
		return errors.New("only the host starts a rotation")
	}
	t.rkmu.Lock()
	pending := t.rkPending
	t.rkmu.Unlock()
	if pending {
		return nil
	}
	if err := t.startRekey(); err != nil {
		t.fail(err)
		return err
	}
	return nil
}

func (t *Tunnel) startRekey() error {
	holes, err := t.holes()
	if err != nil {
		return fmt.Errorf("session ended: %w", err)
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return err
	}
	t.rkmu.Lock()
	t.rkPending, t.rkStarted, t.rkX, t.rkKEM, t.rkHoles = true, time.Now(), x, dk, holes
	t.rkmu.Unlock()
	body := append(x.PublicKey().Bytes(), dk.EncapsulationKey().Bytes()...)
	return t.write(kRekeyStart, 0, body)
}

// onRekeyStart runs on the client: answer, then switch the client's send
// chain right after the answer.
func (t *Tunnel) onRekeyStart(body []byte) error {
	if t.role != roleClient || len(body) != 32+mlkem.EncapsulationKeySize768 {
		return ErrProof
	}
	holes, err := t.holes()
	if err != nil {
		return fmt.Errorf("session ended: %w", err)
	}
	peerX, err := ecdh.X25519().NewPublicKey(body[:32])
	if err != nil {
		return ErrProof
	}
	ek, err := mlkem.NewEncapsulationKey768(body[32:])
	if err != nil {
		return ErrProof
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ss1, err := x.ECDH(peerX)
	if err != nil {
		return ErrProof
	}
	ss2, ct := ek.Encapsulate()
	reply := append(x.PublicKey().Bytes(), ct...)

	t.wmu.Lock()
	err = t.writeLocked(kRekeyReply, 0, reply)
	if err == nil {
		t.send.mix("c2h", [][]byte{ss1, ss2}, holes)
		wipe(t.sendHoles)
		t.sendHoles = append([]byte(nil), holes...)
	}
	t.wmu.Unlock()
	if err != nil {
		return err
	}
	t.rkmu.Lock()
	t.rkClientIn = [][]byte{ss1, ss2, holes}
	t.rkmu.Unlock()
	return nil
}

// onRekeyReply runs on the host: switch the receive chain (the next record
// from the client uses it), send the switch, then switch the send chain.
func (t *Tunnel) onRekeyReply(body []byte) error {
	t.rkmu.Lock()
	x, dk, holes, pending := t.rkX, t.rkKEM, t.rkHoles, t.rkPending
	t.rkmu.Unlock()
	if t.role != roleHost || !pending || len(body) != 32+mlkem.CiphertextSize768 {
		return ErrProof
	}
	peerX, err := ecdh.X25519().NewPublicKey(body[:32])
	if err != nil {
		return ErrProof
	}
	ss1, err := x.ECDH(peerX)
	if err != nil {
		return ErrProof
	}
	ss2, err := dk.Decapsulate(body[32:])
	if err != nil {
		return ErrProof
	}
	t.recv.mix("c2h", [][]byte{ss1, ss2}, holes)
	wipe(t.recvHoles)
	t.recvHoles = append([]byte(nil), holes...)

	t.wmu.Lock()
	err = t.writeLocked(kRekeySwitch, 0, nil)
	if err == nil {
		t.send.mix("h2c", [][]byte{ss1, ss2}, holes)
		wipe(t.sendHoles)
		t.sendHoles = append([]byte(nil), holes...)
	}
	t.wmu.Unlock()
	wipe(ss1)
	wipe(ss2)
	t.rkmu.Lock()
	wipe(t.rkHoles)
	t.rkPending, t.rkX, t.rkKEM, t.rkHoles = false, nil, nil, nil
	t.lastRekey = time.Now()
	t.rkmu.Unlock()
	t.rkBytes.Store(0)
	t.rkTarget.Store(t.policy.next())
	if err != nil {
		return err
	}
	t.Rotations.Add(1)
	return nil
}

// onRekeySwitch runs on the client: the host's next record uses the new
// chain.
func (t *Tunnel) onRekeySwitch() error {
	t.rkmu.Lock()
	in := t.rkClientIn
	t.rkClientIn = nil
	t.rkmu.Unlock()
	if t.role != roleClient || len(in) != 3 {
		return ErrProof
	}
	t.recv.mix("h2c", in[:2], in[2])
	wipe(t.recvHoles)
	t.recvHoles = append([]byte(nil), in[2]...)
	for _, s := range in {
		wipe(s)
	}
	t.rkBytes.Store(0)
	t.Rotations.Add(1)
	return nil
}

// --- channels ---

// OpenChannel asks the other side to open a channel of the given kind.
// It waits up to wait for the answer (a person may be deciding).
func (t *Tunnel) OpenChannel(kind string, meta []byte, wait time.Duration) (*Channel, error) {
	if len(kind) > 32 || len(meta) > 4096 {
		return nil, errors.New("channel request too large")
	}
	t.cmu.Lock()
	if len(t.chans) >= maxChannels {
		t.cmu.Unlock()
		return nil, errors.New("too many open channels")
	}
	id := t.nextID
	t.nextID += 2
	c := newChannel(t, id)
	t.chans[id] = c
	t.cmu.Unlock()
	body := append([]byte{byte(len(kind))}, kind...)
	body = append(body, meta...)
	if err := t.write(kOpen, id, body); err != nil {
		t.drop(id)
		return nil, err
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case res := <-c.opened:
		if res != nil {
			t.drop(id)
			return nil, res
		}
		return c, nil
	case <-timer.C:
		t.drop(id)
		_ = t.write(kCloseCh, id, nil)
		return nil, errors.New("no answer from " + t.Peer)
	case <-t.done:
		return nil, errors.New("session closed")
	}
}

func (t *Tunnel) onOpen(id uint32, body []byte) {
	refuse := func(msg string) { _ = t.write(kOpenFail, id, []byte(msg)) }
	// The other side picks ids of its own parity.
	if (t.role == roleHost) == (id%2 == 0) || len(body) < 1 || len(body) < 1+int(body[0]) {
		t.queue(kOpenFail, id, []byte("bad request"))
		return
	}
	kind := string(body[1 : 1+int(body[0])])
	meta := append([]byte(nil), body[1+int(body[0]):]...)
	t.cmu.Lock()
	if _, dup := t.chans[id]; dup || len(t.chans) >= maxChannels {
		t.cmu.Unlock()
		t.queue(kOpenFail, id, []byte("busy"))
		return
	}
	c := newChannel(t, id)
	t.chans[id] = c
	t.cmu.Unlock()
	go func() {
		var serve func(*Channel)
		msg := "refused"
		if t.opener != nil {
			serve, msg = t.opener(kind, meta)
		}
		if serve == nil {
			t.drop(id)
			refuse(msg)
			return
		}
		if c.isClosed() {
			t.drop(id)
			return
		}
		if err := t.write(kOpenOK, id, nil); err != nil {
			t.drop(id)
			return
		}
		serve(c)
	}()
}

func (t *Tunnel) drop(id uint32) {
	t.cmu.Lock()
	delete(t.chans, id)
	t.cmu.Unlock()
}

// Channel is one stream inside the tunnel, with its own flow control.
type Channel struct {
	t      *Tunnel
	id     uint32
	opened chan error

	mu       sync.Mutex
	cond     *sync.Cond
	credit   int
	inbox    [][]byte
	partial  []byte
	eof      bool // the other side finished writing
	wclosed  bool // we finished writing
	closed   bool
	err      error
	consumed int
}

func newChannel(t *Tunnel, id uint32) *Channel {
	c := &Channel{t: t, id: id, opened: make(chan error, 1), credit: chanWindow}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *Channel) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *Channel) handle(kind byte, body []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch kind {
	case kOpenOK:
		select {
		case c.opened <- nil:
		default:
		}
	case kOpenFail:
		msg := string(body)
		if msg == "" {
			msg = "refused"
		}
		select {
		case c.opened <- errors.New(msg):
		default:
		}
	case kData:
		if c.eof {
			return errors.New("data after the end of a channel")
		}
		if len(c.inbox) >= chanWindow {
			return errors.New("the other side ignored flow control")
		}
		c.inbox = append(c.inbox, append([]byte(nil), body...))
	case kWindow:
		if len(body) != 4 {
			return ErrProof
		}
		// Clamp before adding, so a huge grant can't wrap on 32-bit.
		c.credit += int(min(binary.BigEndian.Uint32(body), uint32(chanWindow)))
		if c.credit > chanWindow {
			c.credit = chanWindow
		}
	case kEOF:
		c.eof = true
	case kCloseCh:
		c.eof = true
		c.closed = true
		if c.err == nil {
			c.err = io.ErrClosedPipe
		}
		go c.t.drop(c.id)
	}
	c.cond.Broadcast()
	return nil
}

func (c *Channel) abort(err error) {
	c.mu.Lock()
	c.closed, c.eof = true, true
	if c.err == nil {
		c.err = err
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	select {
	case c.opened <- err:
	default:
	}
}

// Read reads data the other side wrote; io.EOF once it finished writing.
func (c *Channel) Read(p []byte) (int, error) {
	c.mu.Lock()
	for len(c.partial) == 0 && len(c.inbox) == 0 && !c.eof && !c.closed {
		c.cond.Wait()
	}
	if len(c.partial) == 0 && len(c.inbox) > 0 {
		c.partial = c.inbox[0]
		c.inbox = c.inbox[1:]
		c.consumed++
	}
	if len(c.partial) == 0 {
		err := io.EOF
		if c.closed && c.err != nil && c.err != io.ErrClosedPipe {
			err = c.err
		}
		c.mu.Unlock()
		return 0, err
	}
	n := copy(p, c.partial)
	c.partial = c.partial[n:]
	grant := 0
	if c.consumed >= chanWindow/4 && !c.closed {
		grant, c.consumed = c.consumed, 0
	}
	c.mu.Unlock()
	if grant > 0 {
		_ = c.t.write(kWindow, c.id, binary.BigEndian.AppendUint32(nil, uint32(grant)))
	}
	return n, nil
}

// Write sends data, waiting for the other side to make room.
func (c *Channel) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > MaxRecord {
			n = MaxRecord
		}
		c.mu.Lock()
		for c.credit == 0 && !c.closed && !c.wclosed {
			c.cond.Wait()
		}
		if c.closed || c.wclosed {
			err := c.err
			if err == nil {
				err = io.ErrClosedPipe
			}
			c.mu.Unlock()
			return total, err
		}
		c.credit--
		c.mu.Unlock()
		if err := c.t.write(kData, c.id, p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// CloseWrite tells the other side no more data is coming.
func (c *Channel) CloseWrite() error {
	c.mu.Lock()
	if c.wclosed || c.closed {
		c.mu.Unlock()
		return nil
	}
	c.wclosed = true
	c.cond.Broadcast()
	c.mu.Unlock()
	return c.t.write(kEOF, c.id, nil)
}

// Close ends the channel both ways.
func (c *Channel) Close() error {
	c.mu.Lock()
	already := c.closed
	c.closed, c.eof, c.wclosed = true, true, true
	if c.err == nil {
		c.err = io.ErrClosedPipe
	}
	c.cond.Broadcast()
	c.mu.Unlock()
	c.t.drop(c.id)
	if already {
		return nil
	}
	return c.t.write(kCloseCh, c.id, nil)
}
