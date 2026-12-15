package tui

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/muesli/cancelreader"
	"golang.org/x/term"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/rc"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
)

// Door 3 on screen: the bar a controlled client shows on every screen,
// the ! key that ends control at once, and the host's shell, tmux and
// single-command wizards.

// bgAlert is the controlled client's bar: white on dark red.
const bgAlert = "\x1b[48;5;52;38;5;255;1m"

// drawControlBar lays the "being controlled" bar over the top row of any
// screen while a host may control this device.
func (m *Model) drawControlBar(c *canvas.Canvas) {
	v := m.env.Door.View()
	if !v.Control.Granted {
		return
	}
	text := fmt.Sprintf(" ⚠ %s CAN CONTROL THIS DEVICE until %s", strings.ToUpper(v.Peer), v.Control.Until.Format("15:04"))
	if n := v.Control.Running; n > 0 {
		text += fmt.Sprintf(" · %d open", n)
	}
	text += " · press ! to end it now "
	c.Fill(0, 0, c.Cols, bgAlert)
	c.Put(0, 0, bgAlert, canvas.Fit(text, c.Cols))
}

// controlKey ends control at once on !, whatever screen is up.
func (m *Model) controlKey(name string) bool {
	if name != "!" || !m.env.BeingControlled() {
		return false
	}
	peer := m.env.Door.View().Peer
	m.env.EndControl()
	m.status = statusLine{style: theme.Warn, text: "✓ Ended " + peer + "'s control of this device. Everything it had open stopped."}
	return true
}

// controlTarget picks a client that agreed to be controlled.
func (m *Model) controlTarget(c *Console) (string, bool) {
	cs := m.env.Door.View().Controllable
	switch len(cs) {
	case 0:
		c.Warn("! No client has agreed to be controlled yet.")
		c.Hint("Each client is asked on its own screen after it joins.")
		return "", false
	case 1:
		return cs[0].Name, true
	}
	for i, x := range cs {
		c.Line("  %d. %s (until %s)", i+1, x.Name, x.Until.Format("15:04"))
	}
	n, err := strconv.Atoi(strings.TrimSpace(c.Prompt("Which number", "1")))
	if err != nil || n < 1 || n > len(cs) {
		return "", false
	}
	return cs[n-1].Name, true
}

// controlShell opens a shell, or a tmux session, on a client.
func (m *Model) controlShell(c *Console, tmux bool) {
	e := m.env
	heading(c, c.T.Primary, pick(tmux, "◈ LASTING COMMAND LINE ON THE OTHER DEVICE (TMUX)", "◈ COMMAND LINE ON THE OTHER DEVICE"), true)
	peer, ok := m.controlTarget(c)
	if !ok {
		return
	}
	name := ""
	if tmux {
		name = strings.TrimSpace(c.Prompt("Name for the lasting command line on "+peer, "vault"))
		if err := rc.ValidTmuxName(name); err != nil {
			c.Err("✗ %v", err)
			return
		}
	}
	c.Hint("Everything you type goes to "+peer+" through Door 3. "+peer+" logs when it opens and ends.",
		pick(tmux, "Ctrl-] comes back here; the tmux session keeps running on "+peer+".",
			"Type exit to end the shell, or press Ctrl-] to come back here at once."))
	size := rc.Size{Rows: 24, Cols: 80}
	if f, ok := c.out.(*os.File); ok {
		if w, h, err := term.GetSize(int(f.Fd())); err == nil {
			size = rc.Size{Rows: uint16(h), Cols: uint16(w)}
		}
	}
	termName := os.Getenv("TERM")
	st, err := e.RemoteShell(peer, termName, size, name)
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	c.Line("")
	x, err := attachTerminal(c, st)
	c.Out("\r\n")
	switch {
	case err != nil:
		c.Err("✗ %v", err)
	case x.Left:
		c.OK("✓ Back from %s.%s", peer, pick(tmux, " The tmux session keeps running there.", " The shell there was ended."))
	default:
		c.OK("✓ The %s on %s ended (%s).", pick(tmux, "tmux client", "shell"), peer, x)
	}
}

// attachTerminal joins this terminal to a remote shell: raw keys go
// there, its output comes here, and window size changes follow.
func attachTerminal(c *Console, st rc.Stream) (rc.Exit, error) {
	if c.inFile == nil || !term.IsTerminal(int(c.inFile.Fd())) {
		return rc.Attach(st, c.in, c.out, nil)
	}
	fd := int(c.inFile.Fd())
	if old, err := term.MakeRaw(fd); err == nil {
		defer term.Restore(fd, old)
	}
	cr, err := cancelreader.NewReader(c.inFile)
	if err != nil {
		return rc.Exit{}, err
	}
	defer cr.Close()
	var in io.Reader = cr
	if n := c.in.Buffered(); n > 0 { // keys typed ahead
		b, _ := c.in.Peek(n)
		ahead := append([]byte(nil), b...)
		_, _ = c.in.Discard(n)
		in = io.MultiReader(bytes.NewReader(ahead), cr)
	}
	resize := make(chan rc.Size, 1)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGWINCH)
	defer signal.Stop(sig)
	stop := make(chan struct{})
	outFD := fd
	if f, ok := c.out.(*os.File); ok {
		outFD = int(f.Fd())
	}
	go func() {
		for {
			select {
			case <-sig:
				if w, h, err := term.GetSize(outFD); err == nil {
					select {
					case resize <- rc.Size{Rows: uint16(h), Cols: uint16(w)}:
					default:
					}
				}
			case <-stop:
				return
			}
		}
	}()
	x, err := rc.Attach(st, in, c.out, resize)
	close(stop)
	cr.Cancel()
	return x, err
}

// controlCommand runs one command on a client and shows its output.
func (m *Model) controlCommand(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ ONE COMMAND ON THE OTHER DEVICE", true)
	peer, ok := m.controlTarget(c)
	if !ok {
		return
	}
	cmd := strings.TrimSpace(c.Prompt("Command to run on "+peer, ""))
	if cmd == "" {
		return
	}
	st, err := e.RemoteCommand(peer, cmd)
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	c.Hint("Runs with sh on "+peer+", which logs it. Ctrl-C stops it.", "")
	// Ctrl-C stops the remote command, not this app.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	stopped := make(chan struct{})
	go func() {
		select {
		case <-sig:
			_ = st.Close()
		case <-stopped:
		}
	}()
	start := time.Now()
	x, err := rc.Run(st, c.out)
	close(stopped)
	signal.Stop(sig)
	c.Line("")
	switch {
	case err != nil:
		c.Err("✗ %v", err)
	case x.Code == 0:
		c.OK("✓ Done on %s in %s.", peer, time.Since(start).Round(time.Millisecond))
	default:
		c.Warn("! It ended on %s with %s.", peer, x)
	}
}
