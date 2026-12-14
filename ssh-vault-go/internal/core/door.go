package core

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/catalog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
	"golang.org/x/crypto/chacha20poly1305"
)

// doorSealer seals session seeds under a key from the Door 1 passphrase.
// Once the vault is locked its key is gone and every Open fails, which
// ends the session at its next rotation.
type doorSealer struct{ v *vault.Vault }

func (s doorSealer) aead() (cipherAEAD, error) {
	if s.v == nil {
		return nil, ErrLocked
	}
	k := s.v.SubKey("door-seal")
	if k == nil {
		return nil, ErrLocked
	}
	defer vault.Wipe(k)
	return chacha20poly1305.NewX(k)
}

type cipherAEAD interface {
	NonceSize() int
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

func (s doorSealer) Seal(label string, p []byte) ([]byte, error) {
	a, err := s.aead()
	if err != nil {
		return nil, err
	}
	n := make([]byte, a.NonceSize())
	if _, err := rand.Read(n); err != nil {
		return nil, err
	}
	return a.Seal(n, n, p, []byte("ssh-vault door "+label)), nil
}

func (s doorSealer) Open(label string, c []byte) ([]byte, error) {
	a, err := s.aead()
	if err != nil {
		return nil, err
	}
	if len(c) < a.NonceSize() {
		return nil, errors.New("sealed seed is damaged")
	}
	return a.Open(nil, c[:a.NonceSize()], c[a.NonceSize():], []byte("ssh-vault door "+label))
}

// Question is something only the person can answer: a client's check code
// or a transfer's permission. Unanswered questions count as no.
type Question struct {
	Title    string
	Lines    []string
	Deadline time.Time
	answer   chan bool
	once     sync.Once
}

// Answer gives the person's answer.
func (q *Question) Answer(yes bool) {
	q.once.Do(func() { q.answer <- yes })
}

// Transfer is one item moving in or out, for the session screen.
type Transfer struct {
	ID       int
	Outgoing bool
	Peer     string
	What     string
	Done     int64
	Total    int64
	Result   string
	Finished bool
	Failed   bool
}

// Door is the open three-hole session on this device: a host session or a
// joined one, never both.
type Door struct {
	mu sync.Mutex
	// host or client is set once the session is open.
	host   *door.Host
	client *door.Tunnel
	fwd    *door.SSHForward
	// joining is set while a client is knocking and pairing; joinErr when
	// that failed.
	joining bool
	joinErr error
	// The check code while waiting for the host's OK.
	joinWords, joinHost, joinName string
	// ended is why a joined session ended.
	ended string
	// cancel stops a join still under way; closed is set by CloseSession.
	cancel context.CancelFunc
	closed bool

	questions []*Question
	events    []string
	transfers []*Transfer
	nextXfer  int
}

const maxDoorEvents = 8

func (d *Door) event(s string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, time.Now().Format("15:04:05")+"  "+s)
	if len(d.events) > maxDoorEvents {
		d.events = d.events[len(d.events)-maxDoorEvents:]
	}
}

// Events is the last few things that happened.
func (d *Door) Events() []string {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.events...)
}

// Pending is the oldest unanswered question, or nil.
func (d *Door) Pending() *Question {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for len(d.questions) > 0 {
		q := d.questions[0]
		if q.Deadline.After(now) {
			return q
		}
		d.questions = d.questions[1:]
		q.Answer(false)
	}
	return nil
}

// Answered drops a question once the person answered it.
func (d *Door) Answered(q *Question, yes bool) {
	q.Answer(yes)
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, x := range d.questions {
		if x == q {
			d.questions = append(d.questions[:i], d.questions[i+1:]...)
			break
		}
	}
}

func (d *Door) ask(title string, wait time.Duration, lines ...string) bool {
	q := &Question{Title: title, Lines: lines, Deadline: time.Now().Add(wait), answer: make(chan bool, 1)}
	d.mu.Lock()
	d.questions = append(d.questions, q)
	d.mu.Unlock()
	select {
	case yes := <-q.answer:
		return yes
	case <-time.After(wait):
		q.Answer(false)
		return false
	}
}

func (d *Door) newTransfer(out bool, peer, what string, total int64) *Transfer {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.nextXfer++
	t := &Transfer{ID: d.nextXfer, Outgoing: out, Peer: peer, What: what, Total: total}
	d.transfers = append(d.transfers, t)
	if len(d.transfers) > 6 {
		d.transfers = d.transfers[len(d.transfers)-6:]
	}
	return t
}

func (d *Door) progress(t *Transfer, done int64) {
	d.mu.Lock()
	t.Done = done
	d.mu.Unlock()
}

func (d *Door) finish(t *Transfer, result string, failed bool) {
	d.mu.Lock()
	t.Result, t.Finished, t.Failed = result, true, failed
	d.mu.Unlock()
}

// Transfers is a copy of the recent transfers.
func (d *Door) Transfers() []Transfer {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Transfer, len(d.transfers))
	for i, t := range d.transfers {
		out[i] = *t
	}
	return out
}

// DoorView is a snapshot of the session for the screen.
type DoorView struct {
	Host    *door.Host
	Client  *door.Tunnel
	SSHPort int // the local port leading to the host's sshd (client)
	Joining bool
	JoinErr error
	Words   string
	Peer    string // the host's name (client)
	Name    string // this device's name in the session (client)
	Ended   string
}

// View reads the session state.
func (d *Door) View() DoorView {
	if d == nil {
		return DoorView{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	v := DoorView{Host: d.host, Client: d.client, Joining: d.joining, JoinErr: d.joinErr,
		Words: d.joinWords, Peer: d.joinHost, Name: d.joinName, Ended: d.ended}
	if d.fwd != nil {
		v.SSHPort = d.fwd.Port()
	}
	return v
}

// Active says whether a session is open or being joined.
func (d *Door) Active() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ended == "" && d.joinErr == nil && (d.host != nil || d.client != nil || d.joining)
}

// --- on Env ---

// ErrDoorBusy means a session is already open on this device.
var ErrDoorBusy = errors.New("a session is already open; close it first")

func (e *Env) doorPolicy() door.RekeyPolicy {
	return door.RekeyPolicy{
		MinBytes: int64(e.S.RekeyMinMiB) << 20,
		MaxBytes: int64(e.S.RekeyMaxMiB) << 20,
		Every:    2 * time.Minute,
	}
}

// GatePort is the host's gate port, picked at random the first time.
func (e *Env) GatePort() int {
	if e.S.GatePort == 0 {
		n, err := rand.Int(rand.Reader, big.NewInt(60000-20000))
		if err != nil {
			return 47219
		}
		e.S.GatePort = 20000 + int(n.Int64())
		_ = e.SaveSettings()
	}
	return e.S.GatePort
}

// OpenHostSession opens a host session in the given mode.
func (e *Env) OpenHostSession(mode string) error {
	if !e.Unlocked() {
		return ErrLocked
	}
	if e.Door.Active() {
		return ErrDoorBusy
	}
	if mode != door.ModeTransfer {
		return errors.New("Remote control (Door 3) comes in a later phase")
	}
	if e.DryRun {
		return errors.New("dry run: no session opened")
	}
	var store door.Hole2Store = door.PGStore{DB: catalog.DB{URI: e.S.PGURL}}
	if e.DoorStore != nil {
		store = e.DoorStore
	} else if e.S.PGURL == "" {
		return errors.New("set this host's local Postgres URI in Settings first; hole 2 lives there")
	}
	e.CloseSession("replaced by a new session") // an ended one, if any
	d := &Door{}
	hostLog := e.Log // the session's goroutines never read Env itself
	h, err := door.OpenHost(door.HostConfig{
		Port:    e.GatePort(),
		Mode:    mode,
		Name:    e.S.Device,
		CodeTTL: time.Duration(e.S.CodeMinutes) * time.Minute,
		Policy:  e.doorPolicy(),
		Sealer:  doorSealer{v: e.V},
		Store:   store,
		Approve: func(client, words string) bool {
			return d.ask("Let "+client+" in?", door.ApproveWait,
				client+" paired with your code. Check code:",
				"    "+words,
				"Let them in only if "+client+"'s screen shows the same three words.")
		},
		Opener: func(client string) door.Opener { return e.doorOpener(d, func() string { return client }, true) },
		Event: func(kind, detail string) {
			hostLog.Add("DOOR", detail)
			d.event(detail)
		},
	})
	if err != nil {
		return err
	}
	d.host = h
	e.Door = d
	return nil
}

// doorOpener answers channels the other side opens: transfers (after the
// person allows them) and, on a host, OpenSSH inside the door.
func (e *Env) doorOpener(d *Door, peerName func() string, host bool) door.Opener {
	log, sshd, downloads, device := e.Log, e.S.SSHDPort, e.P.Downloads, e.S.Device
	return func(kind string, meta []byte) (func(*door.Channel), string) {
		peer := peerName()
		switch kind {
		case door.SSHKind:
			if !host {
				return nil, "nobody can open SSH on a client"
			}
			log.Add("DOOR", "OpenSSH through the door for "+peer)
			return door.ServeSSH(sshd), ""
		case door.XferKind:
			o, err := door.ParseOffer(meta)
			if err != nil {
				return nil, err.Error()
			}
			verb := "upload"
			if !host {
				verb = "download"
			}
			if !d.ask(fmt.Sprintf("Allow this %s?", verb), door.ApproveWait,
				fmt.Sprintf("Allow %s of %s from %s?", verb, o.Describe(), peer),
				"It will be saved in "+downloads) {
				log.Add("DOOR", fmt.Sprintf("Refused %s of %s from %s", verb, o.Describe(), peer))
				return nil, "declined by " + device
			}
			t := d.newTransfer(false, peer, o.Describe(), o.Size)
			return func(ch *door.Channel) {
				p, err := door.ReceiveItem(ch, o, downloads, func(done, _ int64) { d.progress(t, done) })
				if err != nil {
					d.finish(t, err.Error(), true)
					log.Add("DOOR", fmt.Sprintf("Transfer of %s from %s failed: %v", o.Describe(), peer, err))
					return
				}
				d.progress(t, o.Size)
				d.finish(t, "saved as "+p, false)
				log.Add("DOOR", fmt.Sprintf("Received %s from %s, saved as %s", o.Describe(), peer, p))
			}, ""
		}
		return nil, "not offered"
	}
}

// AddSessionClient makes a one-time code for a client name.
func (e *Env) AddSessionClient(name string) (string, time.Time, error) {
	h := e.Door.View().Host
	if h == nil {
		return "", time.Time{}, errors.New("no host session is open")
	}
	return h.AddClient(name)
}

// StartJoin begins joining a host with a code. It sets up the session
// state at once and returns the slow part (knock, pairing, waiting for the
// host's OK) to run in the background.
func (e *Env) StartJoin(addr, code string) (func(), error) {
	if !e.Unlocked() {
		return nil, ErrLocked
	}
	if e.Door.Active() {
		return nil, ErrDoorBusy
	}
	if e.DryRun {
		return nil, errors.New("dry run: no session joined")
	}
	e.CloseSession("replaced by a new session") // an ended one, if any
	ctx, cancel := context.WithCancel(context.Background())
	d := &Door{joining: true, cancel: cancel}
	e.Door = d
	sealer := doorSealer{v: e.V}
	host := func() string {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.joinHost == "" {
			return "the host"
		}
		return d.joinHost
	}
	opener := e.doorOpener(d, host, false)
	log := e.Log
	return func() {
		defer cancel()
		t, err := door.Join(ctx, door.JoinConfig{
			Addr: addr, Code: code, Sealer: sealer, Opener: opener,
			Paired: func(host, client, mode, words string) {
				d.mu.Lock()
				d.joinWords, d.joinHost, d.joinName = words, host, client
				d.mu.Unlock()
			},
		})
		if err != nil {
			d.mu.Lock()
			left := d.closed
			d.joining, d.joinErr = false, err
			d.mu.Unlock()
			if left {
				log.Add("DOOR", "Left "+addr+" before the session opened")
			} else {
				log.Add("DOOR", "Join of "+addr+" failed: "+err.Error())
			}
			return
		}
		t.OnClose = func(reason string) {
			log.Add("DOOR", "Session with "+t.Peer+" ended: "+reason)
			d.event("Session ended: " + reason)
			d.mu.Lock()
			d.ended = reason
			f := d.fwd
			d.mu.Unlock()
			if f != nil {
				f.Close()
			}
		}
		f, _ := door.ForwardSSH(t)
		d.mu.Lock()
		if d.closed { // left just as the host let this device in
			d.joining = false
			d.mu.Unlock()
			if f != nil {
				f.Close()
			}
			t.Close("the client left")
			return
		}
		d.client, d.fwd, d.joining = t, f, false
		d.mu.Unlock()
		select {
		case <-t.Done(): // it ended before OnClose was set
			if f != nil {
				f.Close()
			}
			reason := "closed"
			if err := t.Err(); err != nil {
				reason = err.Error()
			}
			d.mu.Lock()
			if d.ended == "" {
				d.ended = reason
			}
			d.mu.Unlock()
		default:
		}
		log.Add("DOOR", fmt.Sprintf("Joined %s's file transfer session as %s", t.Peer, t.Self))
		d.event("Joined " + t.Peer + " as " + t.Self)
	}, nil
}

// SendItem sends a file or folder to a peer in the session: the host to a
// client, or a client to its host. The person on this side has already
// said yes.
func (e *Env) SendItem(peer, path string) error {
	d := e.Door
	v := d.View()
	var t *door.Tunnel
	switch {
	case v.Host != nil:
		t = v.Host.Tunnel(peer)
	case v.Client != nil:
		t = v.Client
	}
	if t == nil {
		return errors.New(peer + " isn't connected")
	}
	o, _, skipped, err := door.Scan(path)
	if err != nil {
		return err
	}
	log := e.Log
	x := d.newTransfer(true, t.Peer, o.Describe(), o.Size)
	go func() {
		name, err := door.SendItem(t, path, func(done, _ int64) { d.progress(x, done) })
		if err != nil {
			d.finish(x, err.Error(), true)
			log.Add("DOOR", fmt.Sprintf("Sending %s to %s failed: %v", o.Describe(), t.Peer, err))
			return
		}
		d.progress(x, o.Size)
		msg := "saved there as " + name
		if skipped > 0 {
			msg += fmt.Sprintf(" (%d links or special files left out)", skipped)
		}
		d.finish(x, msg, false)
		log.Add("DOOR", fmt.Sprintf("Sent %s to %s", o.Describe(), t.Peer))
	}()
	return nil
}

// SessionPeers lists who this device can send to.
func (e *Env) SessionPeers() []string {
	v := e.Door.View()
	if v.Client != nil {
		return []string{v.Client.Peer}
	}
	if v.Host == nil {
		return nil
	}
	var out []string
	for _, c := range v.Host.Clients() {
		if c.State == "connected" {
			out = append(out, c.Name)
		}
	}
	sort.Strings(out)
	return out
}

// CloseSession ends the open session and wipes its keys.
func (e *Env) CloseSession(reason string) {
	d := e.Door
	if d == nil {
		return
	}
	e.Door = nil
	if e.Tunnel.Alias != "" { // a Postgres tunnel through this door
		e.CloseTunnel()
	}
	d.mu.Lock()
	d.closed = true
	qs := d.questions
	d.questions = nil
	h, c, f, cancel := d.host, d.client, d.fwd, d.cancel
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, q := range qs {
		q.Answer(false)
	}
	if f != nil {
		f.Close()
	}
	if c != nil {
		c.Close(reason)
	}
	if h != nil {
		h.Close(reason)
	}
}
