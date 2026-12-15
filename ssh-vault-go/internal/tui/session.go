package tui

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
)

// sessState is what the Doors screen keeps between frames.
type sessState struct {
	code, codeFor string    // the last one-time code made, shown until used or expired
	codeUntil     time.Time // when it expires
	login         string    // the login name on the host, for OpenSSH through the door
	ticking       bool      // a doorTick loop is running
	shown         *core.Question
}

type doorTickMsg struct{}

func doorTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return doorTickMsg{} })
}

// startDoorTick redraws every second while a session is open or the Doors
// screen is up, so questions and progress show without a key press.
func (m *Model) startDoorTick() tea.Cmd {
	if m.sess.ticking {
		return nil
	}
	m.sess.ticking = true
	return doorTick()
}

func (m *Model) doorTicked() (tea.Model, tea.Cmd) {
	if m.scr == scrAuth || (m.env.Door == nil && m.scr != scrSession) {
		m.sess.ticking = false
		return m, nil
	}
	return m, doorTick()
}

// --- the question every screen shows (allow this upload, let X in?) ---

// questionKey answers the question on screen with y or n. It returns false
// when no question is up, so the key goes to the screen as usual.
func (m *Model) questionKey(name string) bool {
	q := m.env.Door.Pending()
	if q == nil {
		m.sess.shown = nil
		return false
	}
	if q != m.sess.shown {
		// A different question than the one drawn: draw it first.
		m.sess.shown = q
		return true
	}
	switch name {
	case "y", "Y":
		m.env.Door.Answered(q, true)
		m.setStatus("✓ Allowed: " + q.Title)
		m.sess.shown = nil
	case "n", "N", "ESC":
		m.env.Door.Answered(q, false)
		m.status = statusLine{style: theme.Warn, text: "✗ Refused: " + q.Title}
		m.sess.shown = nil
	}
	return true // other keys wait until the question is answered
}

// drawQuestion lays a question over whatever screen is up.
func (m *Model) drawQuestion(c *canvas.Canvas) {
	q := m.env.Door.Pending()
	m.sess.shown = q
	if q == nil {
		return
	}
	t := m.env.Theme()
	w := c.Cols - 8
	if w > 70 {
		w = 70
	}
	h := len(q.Lines) + 7
	top := (c.Rows - h) / 2
	left := (c.Cols - w) / 2
	for r := top; r < top+h; r++ {
		c.Fill(r, left, w, "")
	}
	c.Box(top, left, w, h, "⚑ "+q.Title, theme.Warn, t.Accent)
	for i, l := range q.Lines {
		c.Put(top+2+i, left+3, theme.Text, canvas.Fit(l, w-6))
	}
	left2 := time.Until(q.Deadline).Round(time.Second)
	if left2 < 0 {
		left2 = 0
	}
	c.Put(top+h-3, left+3, theme.Muted, canvas.Fit(fmt.Sprintf("No answer in %s counts as no.", left2), w-6))
	c.PutSegs(top+h-2, left+3,
		seg{Style: theme.BgKey, Text: " y "}, seg{Text: " Allow   "},
		seg{Style: theme.BgKey, Text: " n "}, seg{Text: " Refuse"})
}

// --- keys ---

func (m *Model) sessionKey(name string) (tea.Model, tea.Cmd) {
	e := m.env
	v := e.Door.View()
	active := e.Door.Active()
	control := v.Mode == door.ModeControl
	switch name {
	case "b", "B", "ESC", "q", "Q", "QUIT":
		m.scr = scrMain
		return m, m.gather()
	case "?":
		return m, m.wizard(func(c *Console) { showHelp(c, "session", e.P.Downloads) })
	case "r", "R":
		if active {
			return m, nil
		}
		if err := e.OpenHostSession(door.ModeControl); err != nil {
			m.status = statusLine{style: theme.Err, text: "✗ " + err.Error()}
			return m, nil
		}
		m.sess.code = ""
		e.Security("DOOR", fmt.Sprintf("Opened a remote control session on UDP %d", e.GatePort()))
		m.setStatus("✓ Remote control session open. Press a to make a code for the person you help.")
		return m, m.startDoorTick()
	case "o", "O":
		if active {
			return m, nil
		}
		if err := e.OpenHostSession(door.ModeTransfer); err != nil {
			m.status = statusLine{style: theme.Err, text: "✗ " + err.Error()}
			return m, nil
		}
		m.sess.code = ""
		e.Security("DOOR", fmt.Sprintf("Opened a file transfer session on UDP %d", e.GatePort()))
		m.setStatus("✓ Session open. Press a to make a code for each person.")
		return m, m.startDoorTick()
	case "j", "J":
		if active {
			return m, nil
		}
		return m, m.wizard(m.joinWizard)
	case "a", "A":
		if v.Host != nil {
			return m, m.run(false, m.addClient)
		}
	case "s", "S":
		if (v.Host != nil || v.Client != nil) && !control {
			return m, m.wizard(m.sendWizard)
		}
	case "d", "D":
		if v.Host != nil {
			return m, m.run(false, m.dropClient)
		}
	case "l", "L":
		if v.Client != nil && active && !control {
			return m, m.wizard(m.linkWizard)
		}
	case "u", "U":
		if v.Client != nil && len(v.Links) > 0 {
			return m, m.run(false, m.unlinkWizard)
		}
	case "h", "H":
		switch {
		case v.Host != nil && control:
			return m, m.wizard(func(c *Console) { m.controlShell(c, false) })
		case v.Client != nil && !control:
			return m, m.wizard(m.doorShell)
		}
	case "t", "T":
		if v.Host != nil && control {
			return m, m.wizard(func(c *Console) { m.controlShell(c, true) })
		}
	case "c", "C":
		if v.Host != nil && control {
			return m, m.wizard(m.controlCommand)
		}
	case "g", "G":
		if v.Client != nil && !control {
			return m, m.wizard(m.doorPostgres)
		}
	case "p", "P":
		if v.Client != nil && !control {
			return m, m.wizard(m.doorPushKey)
		}
	case "x", "X":
		if e.Door == nil {
			return m, nil
		}
		if !active { // clear an ended or failed session
			e.CloseSession("cleared")
			return m, nil
		}
		return m, m.run(false, func(c *Console) {
			what := pick(v.Host != nil, "Close this session for everyone in it", "Leave this session")
			if strings.ToLower(strings.TrimSpace(c.Prompt(what+"? Every key in it is wiped. (y/n)", "n"))) != "y" {
				return
			}
			e.CloseSession("closed by " + e.S.Device)
			e.Security("DOOR", "Session closed by "+e.S.Device)
			m.sess.code = ""
			m.setStatus("✓ Session closed and its keys wiped.")
		})
	}
	return m, nil
}

func (m *Model) openSession() (tea.Model, tea.Cmd) {
	m.scr = scrSession
	return m, m.startDoorTick()
}

// --- wizards ---

func (m *Model) addClient(c *Console) {
	e := m.env
	c.Hint("", "Name the device that will join, for example pixel or laptop.",
		"You get a one-time code for it. Send the code another way,",
		"for example in a message, and type nothing else with it.")
	name := strings.TrimSpace(c.Prompt("Name for this person (only shown to you)", ""))
	if name == "" {
		return
	}
	code, until, err := e.AddSessionClient(name)
	if err != nil {
		m.status = statusLine{style: theme.Err, text: "✗ " + err.Error()}
		return
	}
	m.sess.code, m.sess.codeFor, m.sess.codeUntil = code, name, until
	e.Security("DOOR", "Made a one-time code for "+name)
	m.setStatus("✓ Code for " + name + " is on screen. It works once.")
}

func (m *Model) dropClient(c *Console) {
	e := m.env
	v := e.Door.View()
	if v.Host == nil {
		return
	}
	cl := v.Host.Clients()
	if len(cl) == 0 {
		m.status = statusLine{style: theme.Warn, text: "Nobody is in this session yet."}
		return
	}
	c.Line("")
	for i, x := range cl {
		c.Line("  %d. %s (%s)", i+1, x.Name, x.State)
	}
	n, err := strconv.Atoi(strings.TrimSpace(c.Prompt("Remove which number? (their code stops working, or they are cut off)", "")))
	if err != nil || n < 1 || n > len(cl) {
		return
	}
	name := cl[n-1].Name
	v.Host.Drop(name)
	if m.sess.codeFor == name {
		m.sess.code = ""
	}
	e.Security("DOOR", "Dropped "+name+" from the session")
	m.setStatus("✓ " + name + " was dropped.")
}

func (m *Model) joinWizard(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ JOIN A SESSION WITH A CODE", true)
	c.Hint("The host's screen shows its address and gate port, and the",
		"person there made a one-time code for this device.",
		"Both devices must be on the same network.")
	peers := e.Peers()
	var hosts []string
	seen := map[string]bool{}
	for _, p := range peers {
		h := hostPart(p.Target)
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if len(hosts) > 0 {
		c.Line("\n%sSaved hosts (enter # or type an address):%s", c.T.Accent, theme.Reset)
		for i, h := range hosts {
			c.Line("  %2d. %s", i+1, h)
		}
	}
	entry := strings.TrimSpace(c.Prompt("Address shown on the other device (like 192.168.1.5:41234)", ""))
	if entry == "" {
		return
	}
	if n, err := strconv.Atoi(entry); err == nil && n >= 1 && n <= len(hosts) {
		entry = hosts[n-1]
	}
	host, port, err := net.SplitHostPort(entry)
	if err != nil {
		host = strings.Trim(entry, "[]")
		port = strings.TrimSpace(c.Prompt("Port number (the part after : on the other device's screen)", ""))
	}
	if pn, err := strconv.Atoi(port); err != nil || pn < 1 || pn > 65535 || host == "" {
		c.Err("✗ That address or port isn't valid.")
		return
	}
	code := c.Secret("One-time code (paste it; dashes are fine)")
	if code == "" {
		return
	}
	if _, err := door.NormalizeCode(code); err != nil {
		c.Err("✗ That doesn't look like a code: %v", err)
		return
	}
	run, err := e.StartJoin(net.JoinHostPort(host, port), code)
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	go run()
	c.OK("✓ Knocking on %s. Watch the session screen for the check code.", host)
}

func (m *Model) sendWizard(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ SEND A FILE OR FOLDER", true)
	type target struct {
		name   string
		sealed bool
	}
	var targets []target
	for _, p := range e.SessionPeers() {
		targets = append(targets, target{name: p})
	}
	for _, p := range e.SealedPeers() {
		targets = append(targets, target{name: p, sealed: true})
	}
	if len(targets) == 0 {
		c.Warn("! Nobody is connected to send to yet.")
		return
	}
	label := func(t target) string {
		if t.sealed {
			return t.name + " (sealed link, the host can't read it)"
		}
		return t.name
	}
	tg := targets[0]
	if len(targets) > 1 {
		for i, t := range targets {
			c.Line("  %d. %s", i+1, label(t))
		}
		n, err := strconv.Atoi(strings.TrimSpace(c.Prompt("Send to which number", "1")))
		if err != nil || n < 1 || n > len(targets) {
			return
		}
		tg = targets[n-1]
	}
	peer := tg.name
	path := expandHome(strings.TrimSpace(c.Prompt("File or folder to send", "")))
	if path == "" {
		return
	}
	o, _, skipped, err := door.Scan(path)
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	c.Line("\n  %s%s%s", theme.White, o.Describe(), theme.Reset)
	if skipped > 0 {
		c.Mute("  %d links or special files will be left out.", skipped)
	}
	what := pick(tg.sealed, "Allow this sealed transfer to ", "Allow this upload to ")
	if strings.ToLower(strings.TrimSpace(c.Prompt(what+peer+"? (y/n)", "n"))) != "y" {
		return
	}
	send := e.SendItem
	if tg.sealed {
		send = e.SendSealed
	}
	if err := send(peer, path); err != nil {
		c.Err("✗ %v", err)
		return
	}
	c.OK("✓ Offered to %s. They're asked to allow it on their side too.", peer)
}

func (m *Model) linkWizard(c *Console) {
	e := m.env
	heading(c, c.T.Primary, "◈ PRIVATE LINK TO ANOTHER GUEST", true)
	c.Hint("Files over a private link pass through the host, but only you",
		"two hold its keys, so the host can't read them. The host is asked",
		"to carry it, and you both compare five safety words before any",
		"file moves.")
	others, err := e.SessionOthers()
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	if len(others) == 0 {
		c.Warn("! Nobody else is in this session yet.")
		return
	}
	peer := others[0]
	if len(others) > 1 {
		for i, n := range others {
			c.Line("  %d. %s", i+1, n)
		}
		n, err := strconv.Atoi(strings.TrimSpace(c.Prompt("Link to which number", "1")))
		if err != nil || n < 1 || n > len(others) {
			return
		}
		peer = others[n-1]
	} else if strings.ToLower(strings.TrimSpace(c.Prompt("Open a private link to "+peer+"? (y/n)", "y"))) != "y" {
		return
	}
	run, err := e.LinkPeer(peer)
	if err != nil {
		c.Err("✗ %v", err)
		return
	}
	go run()
	e.Security("DOOR", "Asked for a sealed link to "+peer)
	c.OK("✓ Asked the host to carry a sealed link to %s. Watch for the safety words.", peer)
}

func (m *Model) unlinkWizard(c *Console) {
	e := m.env
	links := e.Door.View().Links
	if len(links) == 0 {
		return
	}
	heading(c, c.T.Primary, "◈ CLOSE A PRIVATE LINK", true)
	peer := links[0].Peer
	if len(links) > 1 {
		for i, l := range links {
			c.Line("  %d. %s", i+1, l.Peer)
		}
		n, err := strconv.Atoi(strings.TrimSpace(c.Prompt("Close the private link with which number", "")))
		if err != nil || n < 1 || n > len(links) {
			return
		}
		peer = links[n-1].Peer
	} else if strings.ToLower(strings.TrimSpace(c.Prompt("Close the private link with "+peer+"? (y/n)", "n"))) != "y" {
		return
	}
	e.UnlinkPeer(peer, "closed by "+e.S.Device)
	e.Security("DOOR", "Closed the sealed link with "+peer)
	m.setStatus("✓ Sealed link with " + peer + " closed and its keys wiped.")
}

// doorSSH is the ssh setup for the host reached through the door.
func (m *Model) doorSSH(c *Console) (sshx.Options, string, bool) {
	e := m.env
	v := e.Door.View()
	if v.Client == nil || v.SSHPort == 0 {
		c.Err("✗ The session isn't open.")
		return sshx.Options{}, "", false
	}
	if err := e.EnsureKeys(); err != nil {
		c.Err("✗ %v", err)
		return sshx.Options{}, "", false
	}
	def := m.sess.login
	if def == "" {
		def = os.Getenv("USER")
	}
	login := strings.TrimSpace(c.Prompt("Login name on "+v.Peer, def))
	if login == "" || strings.ContainsAny(login, "@ \t'\"") {
		c.Err("✗ That login name isn't valid.")
		return sshx.Options{}, "", false
	}
	m.sess.login = login
	o := sshx.Options{KnownHosts: e.P.KnownHosts, KeyPath: e.P.RunSSHKey,
		Port: strconv.Itoa(v.SSHPort), HostKeyAlias: sshx.DoorAlias(v.Peer)}
	return o, login, true
}

func (m *Model) doorShell(c *Console) {
	e := m.env
	o, login, ok := m.doorSSH(c)
	if !ok {
		return
	}
	peer := e.Door.View().Peer
	c.Hint("OpenSSH runs inside the door, so both locks are on. Type exit to come back.",
		"First time: ssh asks whether to trust "+peer+"'s key. Check it, then type yes.")
	e.Security("DOOR", "Shell through the door on "+peer+" as "+login)
	_ = c.RunCmd(sshx.ShellCommand(o, login+"@127.0.0.1"))
}

func (m *Model) doorPushKey(c *Console) {
	e := m.env
	o, login, ok := m.doorSSH(c)
	if !ok {
		return
	}
	pub := e.PubKey()
	if pub == "" {
		c.Err("✗ No public key found.")
		return
	}
	peer := e.Door.View().Peer
	c.Hint("Copies your key to "+peer+" through the door. It asks for the",
		login+" password on "+peer+" once.")
	cmd := sshx.PushKeyDoorCommand(e.P.KnownHosts, e.P.RunSSHPub, pub, o.Port, login, o.HostKeyAlias)
	if err := c.RunCmd(cmd); err == nil {
		e.Security("KEYPUSH", "Pushed client Ed25519 key to "+peer+" through the door")
		c.OK("✓ Key sent. Shell and Postgres through the door now skip the password.")
	}
}

func (m *Model) doorPostgres(c *Console) {
	e := m.env
	o, login, ok := m.doorSSH(c)
	if !ok {
		return
	}
	peer := e.Door.View().Peer
	remotePG := strings.TrimSpace(c.Prompt("Database port on "+peer, "5432"))
	local := strings.TrimSpace(c.Prompt("Database port on this device", "15432"))
	user := config.Clean(c.Prompt("Database user name", e.S.PGUser))
	name := config.Clean(c.Prompt("Database name", e.S.PGName))
	if !sshx.ValidPort(remotePG) || !sshx.ValidPort(local) {
		c.Err("✗ One of the port numbers isn't valid.")
		return
	}
	if pass := c.Secret("Postgres Password (optional, kept inside the locked vault)"); pass != "" {
		if err := e.SetPGPassword("127.0.0.1", local, name, user, pass); err != nil {
			c.Err("✗ Could not save the password: %v", err)
		}
	}
	e.S.PGUser, e.S.PGName = user, name
	_ = e.SaveSettings()
	if e.Tunnel.Sock != "" {
		e.CloseTunnel()
	}
	target := login + "@127.0.0.1"
	cmd, sock := sshx.OpenCommand(e.P.DataDir, o, target, local, remotePG)
	if err := c.RunCmd(cmd); err != nil {
		e.Security("ALERT", "Postgres tunnel through the door to "+peer+" failed")
		c.Err("✗ The tunnel didn't open.")
		return
	}
	e.Tunnel = sshx.Tunnel{Sock: sock, Target: target, SSHPort: o.Port, LocalPort: local,
		Label: peer + " (door)", Alias: o.HostKeyAlias}
	e.Security("TUNNEL", fmt.Sprintf("Postgres tunnel through the door to %s on 127.0.0.1:%s", peer, local))
	c.OK("✓ Postgres on %s is at 127.0.0.1:%s, inside the door.", peer, local)
	c.Hint("", "Settings › My computers now uses this link. It closes with the session.")
}

// --- drawing ---

func (m *Model) renderSession(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	v := e.Door.View()
	active := e.Door.Active()

	role, mode := "not in one", "—"
	switch {
	case v.Host != nil:
		role, mode = "host", modeName(v.Host.Mode())
	case v.Client != nil:
		role, mode = "guest", modeName(v.Client.Mode)
	case v.Joining:
		role = "joining"
	}
	c.Box(0, 0, cols, 4, sessionTitle(v.Mode), t.Border, t.Accent)
	c.PutSegs(1, 3,
		seg{Text: "You: "}, seg{Style: pick(active, theme.OK, theme.Muted), Text: fmt.Sprintf("%-10s", role)},
		seg{Text: " │ Kind: "}, seg{Style: t.Alt, Text: fmt.Sprintf("%-14s", mode)},
		seg{Text: " │ Device: "}, seg{Style: theme.White, Text: canvas.Fit(e.S.Device, cols-54)})
	if v.Host != nil {
		c.PutSegs(2, 3,
			seg{Text: "Others join at: "}, seg{Style: t.Primary, Text: localIP() + ":" + strconv.Itoa(v.Host.Port())},
			seg{Text: " │ Strangers ignored: "}, seg{Style: pick(v.Host.BadPackets() > 0, theme.Warn, theme.OK), Text: fmt.Sprint(v.Host.BadPackets())})
	} else {
		c.PutSegs(2, 3, seg{Text: "Protection: "}, seg{Style: t.Primary, Text: "3 keys, changed as you go"},
			seg{Text: " │ Nothing kept after it ends"})
	}

	midH := lines - 7
	leftW := cols * 58 / 100
	rightW := cols - leftW - 1
	inner := leftW - 4
	stop := 4 + midH - 1
	c.Box(4, 0, leftW, midH, pick(v.Host != nil, "PEOPLE IN THIS SESSION", "THIS SESSION"), t.Border, t.Accent)
	row := 6
	put := func(style, text string) {
		if row < stop {
			c.Put(row, 2, style, canvas.Fit(text, inner))
		}
		row++
	}
	var keys []string
	switch {
	case v.Host != nil:
		if m.sess.code != "" && time.Now().Before(m.sess.codeUntil) && m.codeWaiting(v.Host) {
			put(t.Accent, "Code for "+m.sess.codeFor+" (works once):")
			put(theme.White, "  "+m.sess.code)
			put(theme.Muted, "  Works until "+m.sess.codeUntil.Format("15:04:05")+". Give it by phone or chat.")
			row++
		}
		cl := v.Host.Clients()
		if len(cl) == 0 {
			put(theme.Muted, "Nobody yet. Press a to make a code for someone.")
		}
		control := v.Mode == door.ModeControl
		granted := map[string]core.ControlTarget{}
		for _, g := range v.Controllable {
			granted[g.Name] = g
		}
		for _, x := range cl {
			st := theme.Text
			detail := ""
			switch x.State {
			case "connected":
				st = theme.OK
				detail = fmt.Sprintf("↑%s ↓%s ⟳%d", door.HumanSize(x.Sent), door.HumanSize(x.Received), x.Rotations)
				if control {
					if g, ok := granted[x.Name]; ok {
						x.State = "you control"
						detail = fmt.Sprintf("until %s ⟳%d", g.Until.Format("15:04"), x.Rotations)
					} else {
						st, x.State, detail = theme.Warn, "deciding", "waiting on a yes"
					}
				}
			case "code waiting":
				detail = "until " + x.Expires.Format("15:04")
			default:
				if x.Words != "" {
					detail = x.Words
				}
			}
			put(st, fmt.Sprintf("%s %-10s %-12s %s", t.Bullet, canvas.Clip(x.Name, 10), canvas.Clip(shortState(x.State), 12), detail))
		}
		if rs := v.Host.Relays(); len(rs) > 0 {
			row++
			put(t.Accent, "Private links you pass along (you can't read them):")
			for _, r := range rs {
				put(theme.Text, fmt.Sprintf("  %s ⇄ %s  →%s ←%s", r.From, r.To,
					door.HumanSize(r.FromTo), door.HumanSize(r.ToFrom)))
			}
		}
		keys = []string{"a", "Add person", "s", "Send", "d", "Remove", "x", "End", "b", "Back"}
		if control {
			if len(v.Controllable) > 0 {
				row++
				put(t.Primary, "h command line  t lasting one  c one command")
			}
			keys = []string{"a", "Add", "h", "Shell", "t", "Lasting", "c", "Command", "d", "Remove", "x", "End"}
		}
	case v.Client != nil && active && v.Mode == door.ModeControl:
		put(theme.OK, "In "+v.Peer+"'s remote control session as "+v.Name+".")
		put(theme.Muted, "Check words were: "+v.Words)
		row++
		if cv := v.Control; cv.Granted {
			put(theme.Warn, v.Peer+" may control this device until "+cv.Until.Format("15:04")+".")
			put(theme.Text, fmt.Sprintf("It ends after %d idle minutes,", e.S.RCIdleMinutes))
			put(theme.Text, "or at once if you press !.")
			row++
			put(theme.Text, fmt.Sprintf("Open now: %d. Keys changed %d times.", cv.Running, v.Client.Rotations.Load()))
			if cv.Last != "" {
				put(theme.Muted, "Last: "+cv.Last)
			}
			put(theme.Muted, "Each shell and command goes in your log.")
			keys = []string{"!", "End now", "x", "Leave", "b", "Back"}
		} else {
			put(theme.Text, "Nothing runs here until you say yes.")
			put(theme.Muted, "Answer the question, or press x to leave.")
			keys = []string{"x", "Leave", "b", "Back"}
		}
	case v.Client != nil && active:
		put(theme.OK, "In "+v.Peer+"'s session as "+v.Name+".")
		put(theme.Muted, "Check words were: "+v.Words)
		row++
		put(theme.Text, fmt.Sprintf("Sent %s, received %s, keys changed %d times.",
			door.HumanSize(v.Client.Sent.Load()), door.HumanSize(v.Client.Received.Load()), v.Client.Rotations.Load()))
		if e.Tunnel.Alias != "" {
			put(theme.Text, "Host's database: 127.0.0.1:"+e.Tunnel.LocalPort+" (through this session).")
		}
		if len(v.Links) > 0 {
			row++
			put(t.Accent, "Private links (only you two hold the keys):")
			for _, l := range v.Links {
				st, txt := theme.Text, ""
				switch {
				case l.Setting:
					txt = "setting up…"
				case !l.OKSelf:
					st, txt = theme.Warn, "compare these words:"
				case !l.OKPeer:
					txt = "waits for " + l.Peer + "'s yes"
				default:
					st, txt = theme.OK, fmt.Sprintf("ready ↑%s ↓%s ⟳%d", door.HumanSize(l.Sent), door.HumanSize(l.Received), l.Rotations)
				}
				put(st, fmt.Sprintf("  ⇄ %-10s %s", canvas.Clip(l.Peer, 10), txt))
				if !l.Setting && !l.OKSelf {
					put(theme.White, "      "+l.Words)
				}
			}
		}
		row++
		put(t.Primary, "s send  l private link  u close link")
		put(theme.Muted, "More: h host's command line  g its database")
		put(theme.Muted, "      p set up login on the host")
		keys = []string{"s", "Send", "l", "Private link", "x", "Leave", "b", "Back", "?", "Help"}
	case v.Joining:
		if v.Words == "" {
			put(theme.Text, "Contacting the host…")
			put(theme.Muted, "If nothing happens, check the address, port and code.")
		} else {
			put(t.Accent, "Check words:")
			put(theme.White, "  "+v.Words)
			row++
			put(theme.Text, "Tell "+v.Peer+"'s person these three words.")
			put(theme.Muted, "They let you in only if their screen shows the same.")
		}
		keys = []string{"x", "Stop", "b", "Back"}
	default:
		switch {
		case v.JoinErr != nil:
			put(theme.Err, "✗ Join failed: "+v.JoinErr.Error())
			row++
		case v.Ended != "":
			put(theme.Warn, "! Last session ended: "+v.Ended)
			row++
		}
		put(t.Primary, "o  Start a session on this device")
		put(theme.Muted, "   You make a one-time code for each person.")
		row++
		put(t.Primary, "j  Join a session with a code")
		put(theme.Muted, "   The host gives you an address and a code.")
		row++
		put(theme.Muted, "Both devices must be on the same Wi-Fi or")
		put(theme.Muted, "network. Remote control: home item 3.")
		keys = []string{"o", "Start", "j", "Join", "b", "Back", "?", "Help"}
		if e.Door != nil {
			keys = append([]string{"x", "Clear"}, keys...)
		}
	}

	c.Box(4, leftW+1, rightW, midH, "WHAT'S HAPPENING", t.Alt, t.Accent)
	rc, ri := leftW+3, rightW-4
	r := 6
	xs := e.Door.Transfers()
	for i := len(xs) - 1; i >= 0 && r < stop; i-- {
		x := xs[i]
		arrow := pick(x.Outgoing, "↑ "+x.Peer, "↓ "+x.Peer)
		st, tail := t.Alt, "0%"
		if x.Failed && strings.Contains(x.Result, "declined") {
			x.Result = "refused"
		}
		switch {
		case x.Failed:
			st, tail = theme.Err, "✗ "+canvas.Clip(x.Result, 24)
		case x.Finished:
			st, tail = theme.OK, "✓"
		case x.Total > 0:
			tail = fmt.Sprintf("%d%%", x.Done*100/x.Total)
		}
		c.Put(r, rc, st, canvas.Fit(tail+" "+arrow+": "+x.What, ri))
		r++
	}
	if len(xs) > 0 {
		r++
	}
	evs := e.Door.Events()
	if len(evs) == 0 && len(xs) == 0 {
		c.Put(r, rc, theme.Muted, canvas.Fit("Nothing yet.", ri))
	}
	for i := len(evs) - 1; i >= 0 && r < stop; i-- {
		c.Put(r, rc, theme.Muted, canvas.Fit(evs[i], ri))
		r++
	}

	drawHintLine(c, lines-3, m.sessionHint(v, active))
	drawKeyBar(c, lines-2, keys...)
	drawStatus(c, m.status)
}

// shortState fits a client's state in its column.
func shortState(s string) string {
	switch {
	case strings.HasPrefix(s, "waiting for you"):
		return "asks to join"
	case s == "code waiting":
		return "has a code"
	}
	return s
}

// codeWaiting says whether the shown code's client still waits for it.
func (m *Model) codeWaiting(h *door.Host) bool {
	for _, x := range h.Clients() {
		if x.Name == m.sess.codeFor {
			return x.State == "code waiting"
		}
	}
	return false
}

func (m *Model) sessionHint(v core.DoorView, active bool) string {
	switch {
	case v.Host != nil && v.Mode == door.ModeControl:
		return "The other device must say yes on its own screen before you can control it."
	case v.Host != nil:
		return "Each person needs their own code. Nobody can control this device."
	case v.Client != nil && active && v.Mode == door.ModeControl:
		return "Press ! on any screen to end the host's control at once."
	case v.Client != nil && active:
		return "Each file is asked about on both devices. l makes a private link to another guest."
	case v.Joining:
		return "Read the check words to the host's person. x stops waiting."
	}
	return "A session lasts until it's closed. Nothing about it is kept afterwards."
}

func modeName(mode string) string {
	switch mode {
	case door.ModeTransfer:
		return "File transfer"
	case door.ModeControl:
		return "Remote control"
	}
	return mode
}

// localIP is this device's address on the local network: the one the
// system would use to reach the outside. No packet is sent.
func localIP() string {
	if c, err := net.Dial("udp4", "192.0.2.1:9"); err == nil {
		defer c.Close()
		if a, ok := c.LocalAddr().(*net.UDPAddr); ok && !a.IP.IsLoopback() {
			return a.IP.String()
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && !n.IP.IsLoopback() {
				return n.IP.String()
			}
		}
	}
	return "this device"
}

// hostPart is the host of a user@host target.
func hostPart(target string) string {
	if i := strings.LastIndex(target, "@"); i >= 0 {
		target = target[i+1:]
	}
	return strings.Trim(target, "[]")
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}
