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
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/rc"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/seclog"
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
	// mode is the session's mode (door.ModeTransfer or door.ModeControl),
	// once known.
	mode string
	// rcs is a client's side of Door 3: nothing runs on this device until
	// its person agrees. granted is a host's list of clients that agreed.
	rcs     *rc.Server
	granted map[string]grantRec

	// peers are this client's sealed links to other clients; linking
	// holds the names being set up.
	peers   map[string]*door.PeerLink
	linking map[string]bool
	sealer  door.Sealer
	policy  door.RekeyPolicy
	// peerOpener makes the opener for one sealed link.
	peerOpener func(peer string) door.Opener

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
	Links   []LinkView // sealed links to other clients (client)
	Mode    string     // door.ModeTransfer or door.ModeControl, once known
	// Control is this client's remote control state (Door 3).
	Control ControlView
	// Controllable lists the clients that let this host control them.
	Controllable []ControlTarget
}

// ControlView is a client's Door 3 state.
type ControlView struct {
	Granted bool
	Until   time.Time
	LastUse time.Time
	Running int    // shells and commands the host has open here
	Last    string // the last thing the host did here
}

// ControlTarget is a client that agreed to be controlled.
type ControlTarget struct {
	Name  string
	Until time.Time
	Idle  int // minutes without input before it ends
}

// LinkView is one sealed link to another client.
type LinkView struct {
	Peer      string
	Words     string
	Setting   bool // still being set up
	OKSelf    bool // this side's person said the words match
	OKPeer    bool // the other side's person did
	Sent      int64
	Received  int64
	Rotations int64
}

// View reads the session state.
func (d *Door) View() DoorView {
	if d == nil {
		return DoorView{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	v := DoorView{Host: d.host, Client: d.client, Joining: d.joining, JoinErr: d.joinErr,
		Words: d.joinWords, Peer: d.joinHost, Name: d.joinName, Ended: d.ended, Mode: d.mode}
	if ok, until := d.rcs.Granted(); ok {
		v.Control = ControlView{Granted: true, Until: until, LastUse: d.rcs.LastUse(),
			Running: d.rcs.Running(), Last: d.rcs.Last()}
	}
	if d.host != nil {
		for name, r := range d.granted {
			g := r.g
			if t := d.host.Tunnel(name); t != nil && t == r.t && time.Now().Before(time.Unix(g.UntilUnix, 0)) {
				v.Controllable = append(v.Controllable, ControlTarget{Name: name,
					Until: time.Unix(g.UntilUnix, 0), Idle: g.IdleMinutes})
			}
		}
		sort.Slice(v.Controllable, func(i, j int) bool { return v.Controllable[i].Name < v.Controllable[j].Name })
	}
	if d.fwd != nil {
		v.SSHPort = d.fwd.Port()
	}
	for name := range d.linking {
		v.Links = append(v.Links, LinkView{Peer: name, Setting: true})
	}
	for name, l := range d.peers {
		s, p := l.Confirmed()
		v.Links = append(v.Links, LinkView{Peer: name, Words: l.Words, OKSelf: s, OKPeer: p,
			Sent: l.T.Sent.Load(), Received: l.T.Received.Load(), Rotations: l.T.Rotations.Load()})
	}
	sort.Slice(v.Links, func(i, j int) bool { return v.Links[i].Peer < v.Links[j].Peer })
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

// doorPolicy says when the host mixes a fresh exchange into hole 3: for
// file transfer after a random 8-32 MiB or 2 minutes (Door 2), for remote
// control on a timer, 60 seconds by default, and after 64 MiB (Door 3).
func (e *Env) doorPolicy(mode string) door.RekeyPolicy {
	if mode == door.ModeControl {
		return door.RekeyPolicy{
			MinBytes: 64 << 20,
			MaxBytes: 64 << 20,
			Every:    time.Duration(e.S.RCRekeySeconds) * time.Second,
		}
	}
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
	if mode != door.ModeTransfer && mode != door.ModeControl {
		return errors.New("pick File transfer or Remote control")
	}
	if e.DryRun {
		return errors.New("dry run: no session opened")
	}
	var store door.Hole2Store = door.PGStore{DB: catalog.DB{URI: e.S.PGURL}}
	if e.DoorStore != nil {
		store = e.DoorStore
	} else if e.S.PGURL == "" {
		return errors.New("this device needs its own database to start a session: set it in Settings › My computers › Database login › Database on this device")
	}
	e.CloseSession("replaced by a new session") // an ended one, if any
	d := &Door{mode: mode}
	hostLog := e.Log // the session's goroutines never read Env itself
	mk := e.openers()
	h, err := door.OpenHost(door.HostConfig{
		Port:    e.GatePort(),
		Mode:    mode,
		Name:    e.S.Device,
		CodeTTL: time.Duration(e.S.CodeMinutes) * time.Minute,
		Policy:  e.doorPolicy(mode),
		Sealer:  doorSealer{v: e.V},
		Store:   store,
		Approve: func(client, words string) bool {
			return d.ask("Let "+client+" in?", door.ApproveWait,
				client+" paired with your code. Check code:",
				"    "+words,
				"Let them in only if "+client+"'s screen shows the same three words.")
		},
		Opener: func(client string) door.Opener { return mk(d, func() string { return client }, roleHost) },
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

const (
	roleHost   = "host"
	roleClient = "client"
	rolePeer   = "peer" // a sealed link to another client
)

// doorOpener answers channels the other side opens: transfers (after the
// person allows them); on a host, OpenSSH inside the door, the list of
// clients and sealed links between clients (after the person allows
// carrying them); on a client, a sealed link another client asked for.
func (e *Env) doorOpener(d *Door, peerName func() string, role string) door.Opener {
	return e.openers()(d, peerName, role)
}

// openers captures the settings an opener needs, so the session's
// goroutines never read Env itself.
func (e *Env) openers() func(d *Door, peerName func() string, role string) door.Opener {
	log, sshd, downloads, device := e.Log, e.S.SSHDPort, e.P.Downloads, e.S.Device
	return func(d *Door, peerName func() string, role string) door.Opener {
		return openerFor(log, sshd, downloads, device, d, peerName, role)
	}
}

func openerFor(log *seclog.Log, sshd int, downloads, device string, d *Door, peerName func() string, role string) door.Opener {
	return func(kind string, meta []byte) (func(*door.Channel), string) {
		peer := peerName()
		if role != rolePeer && d.sessMode() == door.ModeControl {
			return controlOpener(log, d, peer, role, kind, meta)
		}
		switch kind {
		case door.SSHKind:
			if role != roleHost {
				return nil, "nobody can open SSH on a client"
			}
			log.Add("DOOR", "OpenSSH through the door for "+peer)
			return door.ServeSSH(sshd), ""
		case door.WhoKind:
			h := d.View().Host
			if role != roleHost || h == nil {
				return nil, "not offered"
			}
			return h.ServeWho(peer), ""
		case door.PeerKind:
			switch role {
			case roleHost:
				return d.hostRelay(log, peer, string(meta))
			case roleClient:
				return d.acceptLink(log, string(meta))
			}
			return nil, "not offered on a sealed link"
		case door.XferKind:
			o, err := door.ParseOffer(meta)
			if err != nil {
				return nil, err.Error()
			}
			title, verb := "Allow this upload?", "upload"
			switch role {
			case roleClient:
				title, verb = "Allow this download?", "download"
			case rolePeer:
				title, verb = "Allow this sealed transfer?", "sealed transfer"
			}
			if !d.ask(title, door.ApproveWait,
				fmt.Sprintf("Allow %s of %s from %s?", verb, o.Describe(), peer),
				"It will be saved in "+downloads) {
				log.Add("DOOR", fmt.Sprintf("Refused %s of %s from %s", verb, o.Describe(), peer))
				return nil, "declined by " + device
			}
			from := peer
			if role == rolePeer {
				from += " (sealed)"
			}
			t := d.newTransfer(false, from, o.Describe(), o.Size)
			return func(ch *door.Channel) {
				p, err := door.ReceiveItem(ch, o, downloads, func(done, _ int64) { d.progress(t, done) })
				if err != nil {
					d.finish(t, err.Error(), true)
					log.Add("DOOR", fmt.Sprintf("Transfer of %s from %s failed: %v", o.Describe(), peer, err))
					return
				}
				d.progress(t, o.Size)
				d.finish(t, "saved as "+p, false)
				log.Add("DOOR", fmt.Sprintf("Received %s from %s, saved as %s", o.Describe(), from, p))
			}, ""
		}
		return nil, "not offered"
	}
}

// hostRelay answers a client that asks for a sealed link to another
// client: the host's person decides, then the host carries it.
func (d *Door) hostRelay(log *seclog.Log, from, to string) (func(*door.Channel), string) {
	h := d.View().Host
	if h == nil {
		return nil, "the session is closing"
	}
	if door.ValidName(to) != nil || h.Tunnel(to) == nil || to == from {
		return nil, to + " isn't in this session"
	}
	if !d.ask("Carry a sealed link?", door.ApproveWait,
		from+" wants a sealed link to "+to+" for sending files.",
		"You carry it but can't read it: you see only how much passes.",
		"Both of them still allow each file on their own screens.") {
		log.Add("DOOR", "Refused a sealed link from "+from+" to "+to)
		return nil, "the host said no"
	}
	b, err := h.OpenRelay(from, to)
	if err != nil {
		return nil, err.Error()
	}
	log.Add("DOOR", "Carrying a sealed link from "+from+" to "+to)
	return func(a *door.Channel) { h.Relay(a, b, from, to) }, ""
}

// acceptLink takes a sealed link the host opened for another client.
func (d *Door) acceptLink(log *seclog.Log, from string) (func(*door.Channel), string) {
	d.mu.Lock()
	t, sealer, policy := d.client, d.sealer, d.policy
	busy := d.peers[from] != nil || d.linking[from]
	full := len(d.peers)+len(d.linking) >= maxLinks
	if t != nil && !busy && !full {
		if d.linking == nil {
			d.linking = map[string]bool{}
		}
		d.linking[from] = true
	}
	d.mu.Unlock()
	switch {
	case t == nil:
		return nil, "not in a session"
	case busy:
		return nil, "a link with " + from + " is already open"
	case full:
		return nil, "too many sealed links"
	}
	opener := d.linkOpener(log, from)
	return func(ch *door.Channel) {
		l, err := door.AcceptPeer(ch, t, from, door.PeerConfig{Sealer: sealer, Policy: policy, Opener: opener})
		d.linked(log, from, l, err)
	}, ""
}

const maxLinks = 8

// linkOpener answers what the other client offers over a sealed link.
// The env's settings it needs were captured when the session opened.
func (d *Door) linkOpener(log *seclog.Log, peer string) door.Opener {
	d.mu.Lock()
	op := d.peerOpener
	d.mu.Unlock()
	if op == nil {
		return func(string, []byte) (func(*door.Channel), string) { return nil, "refused" }
	}
	return op(peer)
}

// linked files a sealed link once it's set up (or failed) and asks this
// side's person to compare the safety words.
func (d *Door) linked(log *seclog.Log, peer string, l *door.PeerLink, err error) {
	d.mu.Lock()
	delete(d.linking, peer)
	closed := d.closed
	if err == nil && !closed {
		if d.peers == nil {
			d.peers = map[string]*door.PeerLink{}
		}
		d.peers[peer] = l
	}
	d.mu.Unlock()
	if err != nil {
		log.Add("DOOR", "Sealed link with "+peer+" failed: "+err.Error())
		d.event("Sealed link with " + peer + " failed")
		return
	}
	if closed {
		l.T.Close("the session closed")
		return
	}
	l.SetOnPeerConfirmed(func() { d.event(peer + " confirmed the safety words") })
	l.T.SetOnClose(func(reason string) {
		d.mu.Lock()
		if d.peers[peer] == l {
			delete(d.peers, peer)
		}
		d.mu.Unlock()
		log.Add("DOOR", "Sealed link with "+peer+" ended: "+reason)
		d.event("Sealed link with " + peer + " ended: " + reason)
	})
	select {
	case <-l.T.Done(): // it ended already
		return
	default:
	}
	log.Add("DOOR", fmt.Sprintf("Sealed link with %s set up; safety words %q", peer, l.Words))
	d.event("Sealed link with " + peer + ": compare the safety words")
	go func() {
		yes := d.ask("Do the safety words match?", door.ApproveWait,
			"Sealed link with "+peer+". Safety words:",
			"    "+l.Words,
			"Compare them with "+peer+"'s person by voice or another app,",
			"not through the host. Say yes only if all five match.")
		if !yes {
			log.Add("ALERT", "Safety words with "+peer+" not confirmed; the sealed link was closed")
			l.T.Close("the safety words weren't confirmed")
			return
		}
		if err := l.Confirm(); err != nil {
			log.Add("DOOR", "Couldn't tell "+peer+" the words matched: "+err.Error())
			return
		}
		log.Add("DOOR", "Safety words with "+peer+" confirmed")
		d.event("You confirmed the safety words with " + peer)
	}()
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
	mk := e.openers()
	d.sealer, d.policy = sealer, e.doorPolicy(door.ModeTransfer)
	d.rcs = &rc.Server{Log: e.Log.Add}
	limits := rc.Limits{Idle: time.Duration(e.S.RCIdleMinutes) * time.Minute,
		Max: time.Duration(e.S.RCMaxMinutes) * time.Minute}
	device := e.S.Device
	d.peerOpener = func(p string) door.Opener { return mk(d, func() string { return p }, rolePeer) }
	opener := e.doorOpener(d, host, roleClient)
	log := e.Log
	return func() {
		defer cancel()
		t, err := door.Join(ctx, door.JoinConfig{
			Addr: addr, Code: code, Sealer: sealer, Opener: opener,
			Paired: func(host, client, mode, words string) {
				d.mu.Lock()
				d.joinWords, d.joinHost, d.joinName, d.mode = words, host, client, mode
				d.rcs.Host = host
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
		t.SetOnClose(func(reason string) {
			d.rcs.Stop()
			log.Add("DOOR", "Session with "+t.Peer+" ended: "+reason)
			d.event("Session ended: " + reason)
			d.mu.Lock()
			d.ended = reason
			f := d.fwd
			d.mu.Unlock()
			if f != nil {
				f.Close()
			}
		})
		control := t.Mode == door.ModeControl
		var f *door.SSHForward
		if !control {
			f, _ = door.ForwardSSH(t)
		}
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
		case <-t.Done(): // it ended before the forwarder was filed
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
		if control {
			log.Add("DOOR", fmt.Sprintf("Joined %s's remote control session as %s", t.Peer, t.Self))
			d.event("Joined " + t.Peer + " as " + t.Self + ": decide on control")
			d.askControl(log, t, device, limits)
			return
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
	if v.Mode == door.ModeControl {
		return errControlOnly
	}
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

// SessionOthers asks the host which other clients are in the session.
func (e *Env) SessionOthers() ([]string, error) {
	c := e.Door.View().Client
	if c == nil {
		return nil, errors.New("join a session first")
	}
	return door.Who(c)
}

// LinkPeer starts a sealed link to another client in the session. It
// returns the slow part (the host's OK, the exchange) to run in the
// background; the safety words then show as a question.
func (e *Env) LinkPeer(peer string) (func(), error) {
	d := e.Door
	if d == nil {
		return nil, errors.New("join a session first")
	}
	if err := door.ValidName(peer); err != nil {
		return nil, err
	}
	if d.sessMode() == door.ModeControl {
		return nil, errControlOnly
	}
	d.mu.Lock()
	t, sealer, policy := d.client, d.sealer, d.policy
	busy := d.peers[peer] != nil || d.linking[peer]
	full := len(d.peers)+len(d.linking) >= maxLinks
	if t != nil && !busy && !full {
		if d.linking == nil {
			d.linking = map[string]bool{}
		}
		d.linking[peer] = true
	}
	d.mu.Unlock()
	switch {
	case t == nil:
		return nil, errors.New("join a session first")
	case peer == t.Self:
		d.mu.Lock()
		delete(d.linking, peer)
		d.mu.Unlock()
		return nil, errors.New("that's this device")
	case busy:
		return nil, errors.New("a sealed link with " + peer + " is already open")
	case full:
		return nil, errors.New("too many sealed links")
	}
	log := e.Log
	opener := d.linkOpener(log, peer)
	return func() {
		d.event("Asking " + t.Peer + " for a sealed link to " + peer)
		l, err := door.DialPeer(t, peer, door.PeerConfig{Sealer: sealer, Policy: policy, Opener: opener})
		d.linked(log, peer, l, err)
	}, nil
}

// UnlinkPeer closes a sealed link and wipes its keys.
func (e *Env) UnlinkPeer(peer, reason string) {
	d := e.Door
	if d == nil {
		return
	}
	d.mu.Lock()
	l := d.peers[peer]
	d.mu.Unlock()
	if l != nil {
		l.T.Close(reason)
	}
}

// SealedPeers lists the clients this client can send to over a sealed
// link: the ones whose safety words this side's person confirmed.
func (e *Env) SealedPeers() []string {
	var out []string
	for _, l := range e.Door.View().Links {
		if l.OKSelf {
			out = append(out, l.Peer)
		}
	}
	return out
}

// SendSealed sends a file or folder over a sealed link. The person on
// this side has already said yes.
func (e *Env) SendSealed(peer, path string) error {
	d := e.Door
	if d == nil {
		return errors.New("no session is open")
	}
	d.mu.Lock()
	l := d.peers[peer]
	d.mu.Unlock()
	if l == nil {
		return errors.New("no sealed link with " + peer)
	}
	if s, _ := l.Confirmed(); !s {
		return door.ErrWordsNotConfirmed
	}
	o, _, skipped, err := door.Scan(path)
	if err != nil {
		return err
	}
	log := e.Log
	x := d.newTransfer(true, peer+" (sealed)", o.Describe(), o.Size)
	go func() {
		name, err := l.SendItem(path, func(done, _ int64) { d.progress(x, done) })
		if err != nil {
			d.finish(x, err.Error(), true)
			log.Add("DOOR", fmt.Sprintf("Sending %s to %s over the sealed link failed: %v", o.Describe(), peer, err))
			return
		}
		d.progress(x, o.Size)
		msg := "saved there as " + name
		if skipped > 0 {
			msg += fmt.Sprintf(" (%d links or special files left out)", skipped)
		}
		d.finish(x, msg, false)
		log.Add("DOOR", fmt.Sprintf("Sent %s to %s over the sealed link", o.Describe(), peer))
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
	h, c, f, cancel, rcs := d.host, d.client, d.fwd, d.cancel, d.rcs
	var links []*door.PeerLink
	for _, l := range d.peers {
		links = append(links, l)
	}
	d.mu.Unlock()
	rcs.Stop()
	for _, l := range links {
		l.T.Close(reason)
	}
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
