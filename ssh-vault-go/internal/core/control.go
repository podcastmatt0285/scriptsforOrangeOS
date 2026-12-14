package core

import (
	"errors"
	"fmt"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/rc"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/seclog"
)

// Door 3: remote control. A client that agrees lets the host open a shell,
// a tmux session or single commands on it. Nobody can control a host, and
// a remote control session carries nothing else: no transfers, no OpenSSH
// to the host, no sealed links.

// grantRec is a client's yes, tied to the connection that gave it.
type grantRec struct {
	g rc.Grant
	t *door.Tunnel
}

var errControlOnly = errors.New("this is a remote control session; files move in a file transfer session")

// sessMode is the session's mode, once known.
func (d *Door) sessMode() string {
	if d == nil {
		return ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.mode
}

// controlOpener answers channels in a remote control session.
func controlOpener(log *seclog.Log, d *Door, peer, role, kind string, meta []byte) (func(*door.Channel), string) {
	switch role {
	case roleHost:
		if kind != rc.ConsentKind {
			return nil, "a host can't be controlled, and this session carries only remote control"
		}
		g, err := rc.ParseGrant(meta)
		if err != nil {
			return nil, err.Error()
		}
		d.mu.Lock()
		h := d.host
		d.mu.Unlock()
		if h == nil {
			return nil, "the session is closing"
		}
		t := h.Tunnel(peer)
		d.mu.Lock()
		if d.granted == nil {
			d.granted = map[string]grantRec{}
		}
		// The yes belongs to this connection: if the name rejoins, the
		// new connection has to agree again.
		d.granted[peer] = grantRec{g: g, t: t}
		d.mu.Unlock()
		until := time.Unix(g.UntilUnix, 0).Format("15:04")
		log.Add("DOOR", fmt.Sprintf("%s lets this host control it until %s", peer, until))
		d.event(peer + " lets you control it until " + until)
		return func(ch *door.Channel) { _ = ch.Close() }, ""
	case roleClient:
		d.mu.Lock()
		s := d.rcs
		d.mu.Unlock()
		switch kind {
		case rc.ShellKind:
			return wrapRC(s.OpenShell(meta))
		case rc.CmdKind:
			return wrapRC(s.OpenCmd(meta))
		}
		return nil, "this session carries only remote control"
	}
	return nil, "not offered"
}

func wrapRC(serve func(rc.Stream), msg string) (func(*door.Channel), string) {
	if serve == nil {
		return nil, msg
	}
	return func(ch *door.Channel) { serve(ch) }, ""
}

// askControl asks this client's person whether the host may control this
// device. Nothing runs until they say yes; a no leaves the session.
func (d *Door) askControl(log *seclog.Log, t *door.Tunnel, device string, l rc.Limits) {
	go func() {
		yes := d.ask("Let "+t.Peer+" control this device?", door.ApproveWait,
			fmt.Sprintf("%s can open a shell, tmux and single commands on %s,", t.Peer, device),
			fmt.Sprintf("for up to %s, and it ends after %s unused.", humanDur(l.Max), humanDur(l.Idle)),
			"Each shell and command goes in this device's security log.",
			"Press ! on any screen to end it at once.")
		select {
		case <-t.Done():
			return
		default:
		}
		if !yes {
			log.Add("DOOR", "Said no to remote control by "+t.Peer)
			t.Close(device + " said no to remote control")
			return
		}
		d.mu.Lock()
		s := d.rcs
		d.mu.Unlock()
		g := s.Grant(l)
		ch, err := t.OpenChannel(rc.ConsentKind, rc.Meta(g), door.ApproveWait)
		if err != nil {
			log.Add("DOOR", "Couldn't tell "+t.Peer+" about the yes: "+err.Error())
			t.Close("the host didn't take the yes: " + err.Error())
			return
		}
		_ = ch.Close()
		until := time.Unix(g.UntilUnix, 0).Format("15:04")
		log.Add("ALERT", fmt.Sprintf("%s may control this device until %s", t.Peer, until))
		d.event(t.Peer + " may control this device until " + until)
		go s.Watch(t.Done(), func(why string) { t.Close(why) })
	}()
}

func humanDur(x time.Duration) string {
	switch {
	case x >= time.Hour && x%time.Hour == 0:
		n := int(x / time.Hour)
		return fmt.Sprintf("%d hour%s", n, pick(n == 1, "", "s"))
	case x >= time.Hour:
		return fmt.Sprintf("%dh%02dm", int(x/time.Hour), int(x%time.Hour/time.Minute))
	}
	n := int(x / time.Minute)
	return fmt.Sprintf("%d minute%s", n, pick(n == 1, "", "s"))
}

func pick(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

// openControl opens a Door 3 channel to a client that agreed.
func (e *Env) openControl(peer, kind string, meta []byte) (*door.Channel, error) {
	v := e.Door.View()
	if v.Host == nil || v.Mode != door.ModeControl {
		return nil, errors.New("open a remote control session first")
	}
	ok := false
	for _, c := range v.Controllable {
		ok = ok || c.Name == peer
	}
	if !ok {
		return nil, errors.New(peer + " hasn't agreed to be controlled")
	}
	t := v.Host.Tunnel(peer)
	if t == nil {
		return nil, errors.New(peer + " isn't connected")
	}
	return t.OpenChannel(kind, meta, door.ApproveWait)
}

// RemoteShell opens a shell on a client, or the named tmux session when
// tmux isn't empty. The caller attaches a terminal with rc.Attach.
func (e *Env) RemoteShell(peer, term string, size rc.Size, tmux string) (rc.Stream, error) {
	if tmux != "" {
		if err := rc.ValidTmuxName(tmux); err != nil {
			return nil, err
		}
	}
	ch, err := e.openControl(peer, rc.ShellKind,
		rc.Meta(rc.ShellRequest{Term: term, Rows: size.Rows, Cols: size.Cols, Tmux: tmux}))
	if err != nil {
		return nil, err
	}
	what := "a shell"
	if tmux != "" {
		what = "tmux session '" + tmux + "'"
	}
	e.Log.Add("DOOR", fmt.Sprintf("Opened %s on %s through Door 3", what, peer))
	return ch, nil
}

// RemoteCommand runs one command on a client. The caller reads its output
// with rc.Run.
func (e *Env) RemoteCommand(peer, cmd string) (rc.Stream, error) {
	if _, err := rc.ParseCmd(rc.Meta(rc.CmdRequest{Cmd: cmd})); err != nil {
		return nil, err
	}
	ch, err := e.openControl(peer, rc.CmdKind, rc.Meta(rc.CmdRequest{Cmd: cmd}))
	if err != nil {
		return nil, err
	}
	e.Log.Add("DOOR", fmt.Sprintf("Ran a command on %s through Door 3: %s", peer, cmd))
	return ch, nil
}

// BeingControlled says whether a host may control this device now.
func (e *Env) BeingControlled() bool {
	return e.Door.View().Control.Granted
}

// ControlLastUse is when the host last used its control of this device,
// so remote use counts as use for the idle lock.
func (e *Env) ControlLastUse() time.Time {
	v := e.Door.View()
	if !v.Control.Granted {
		return time.Time{}
	}
	return v.Control.LastUse
}

// EndControl ends remote control of this device at once: every shell and
// command stops and the session closes.
func (e *Env) EndControl() {
	if !e.BeingControlled() {
		return
	}
	e.Security("ALERT", "Ended remote control of this device at once")
	e.CloseSession("remote control ended on " + e.S.Device)
}
