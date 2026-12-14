package tui

import (
	"fmt"
	"strings"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

// Minimum size, as in the bash get_term_size.
const (
	minCols  = 64
	minLines = 22
)

type seg = canvas.Seg

// desk is one sub-dashboard's menu.
type desk struct {
	items []string
	hints []string
}

var dataDesk = desk{
	items: []string{
		"Connect / Switch Host Profile (Encrypted SSH + DB Tunnel)",
		"Push Client SSH Public Key to Host (First-Time Setup)",
		".v512 Sealed Files (Seal / Open with a Passphrase)",
		"Host & Publish File / Folder / Media (with .v512 Seal)",
		"Browse Hosted Catalog, Download & Auto-Decrypt",
		"Stream Hosted Media Directly Over SSH Pipe",
		"Close Active SSH Data Tunnel",
	},
	hints: []string{
		"Link to the host. First time? Do Push Key first.",
		"Once per host: copies your key, asks its password once.",
		"Seal or open a .v512 file with its own passphrase.",
		"Run on the host: lists a file there for others to get.",
		"See the host's file list; type an ID to download it.",
		"Play audio/video from the host. Not for .v512 files.",
		"Disconnect from the host.",
	},
}

var remoteDesk = desk{
	items: []string{
		"Launch Encrypted Interactive Remote Shell (Hardened SSH)",
		"Attach / Create Persistent Remote tmux Session",
		"Request Remote Control Authorization (via Postgres Queue)",
		"Host Approval Gate (Approve / Deny Incoming Control Requests)",
		"Dispatch Single Audited Remote Command",
		"Emergency Revoke & Terminate Remote Sessions",
	},
	hints: []string{
		"Use the host's command line here. Type exit to leave.",
		"A host command line that keeps running if you disconnect.",
		"Ask the host for permission. Only if its gate is ENFORCED.",
		"On the host: approve or deny requests from other devices.",
		"Run one command on the host and see what it prints.",
		"Emergency: cut every link to every host right now.",
	},
}

var securityDesk = desk{
	items: []string{
		"Live Connection & Port Inspector (Open / Close Ports & Tunnels)",
		"Saved Host Profiles, SSH Public Key Push & Known Hosts",
		"Live Network Traffic & Socket Bandwidth Gauge (RX / TX)",
		"Postgres Database Health, Interface Bind & Session Monitor",
		"Remote Device Telemetry (CPU, RAM, Load & Uptime via SSH)",
		".v512 Sealed Files (Seal / Open with a Passphrase)",
		"Re-seal Old .v512 Files (from the Bash Version)",
		"Force New Key Signing & Ban / Block / Report Malicious IP",
	},
	hints: []string{
		"See what's listening; close tunnels or stop a program.",
		"Hosts you've connected to, their keys, and your own key.",
		"Live upload and download speed. Press q to stop it.",
		"Check the host's database answers, and who is using it.",
		"CPU, memory and uptime of the host, or of this device.",
		"Seal or open a .v512 file with its own passphrase.",
		"Turn old bash .v512 files into passphrase-sealed ones.",
		"New SSH key, block an IP, write a report, or read logs.",
	},
}

var settingsDesk = desk{
	items: []string{
		"Color Scheme Theme (OrangeOS / Cyan / Matrix / Crimson)",
		"Font & Glyph Mode (Nerd Unicode / Clean ASCII)",
		"Edit Username & Device Name",
		"Edit User Profile (Bio & Avatar Badge/Path)",
		"Change Door 1 Passphrase",
		"Toggle Remote Control Host Approval Gate",
		"Configure Tunnel Postgres Role, Database & Password",
		"Configure Default Local Postgres URI",
		"Idle Lock Timer (Minutes or Never)",
		"Door Sessions (Gate Port, Code Time, Key Changes, sshd Port)",
	},
	hints: []string{
		"Each Enter switches to the next color scheme.",
		"Use ASCII if you see boxes or ? instead of symbols.",
		"The name shown on screen and put on new keys.",
		"The short text and badge shown at the top.",
		"Change the passphrase that opens ssh-vault.",
		"Host only: other devices must ask before remote use.",
		"Database login that c uses on the host.",
		"Database used when no host is connected.",
		"Locks the app after this long with no key press.",
		"How hosting a door session works on this device.",
	},
}

// statusLine is the bottom line message (STATUS_MSG), shown once.
type statusLine struct {
	style, text string
}

func pick(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func pgColor(state string) string { return pick(state == "ONLINE", theme.OK, theme.Warn) }
func alertColor(n int) string     { return pick(n > 0, theme.Err, theme.OK) }

// drawHintLine is the bash draw_hint_line.
func drawHintLine(c *canvas.Canvas, row int, text string) {
	c.Put(row, 1, theme.Muted, canvas.Fit("Tip: "+text, c.Cols-2))
}

// drawHintAt is the bash draw_hint_at.
func drawHintAt(c *canvas.Canvas, row, col, width int, text string) {
	c.Put(row, col, theme.Muted, canvas.Fit(text, width))
}

// drawKeyBar draws " key " chips and labels from pairs.
func drawKeyBar(c *canvas.Canvas, row int, pairs ...string) {
	col := 1
	for i := 0; i+1 < len(pairs); i += 2 {
		col = c.Put(row, col, theme.BgKey, " "+pairs[i]+" ")
		label := " " + pairs[i+1]
		if i+2 < len(pairs) {
			label += "  "
		}
		col = c.Put(row, col, "", label)
	}
}

func drawStatus(c *canvas.Canvas, s statusLine) {
	if s.text == "" {
		return
	}
	c.Put(c.Rows-1, 1, s.style, canvas.Fit(s.text, c.Cols-2))
}

// drawMenu draws a desk's items like the bash loops: selected item on the
// selection background with an arrow, others with a bullet.
func drawMenu(c *canvas.Canvas, t theme.Theme, items []string, sel, row, col, fitW, step, stopRow int) {
	for i, it := range items {
		if stopRow > 0 && row >= stopRow {
			break
		}
		if i == sel {
			c.Put(row, col, t.BgSel+theme.White, " "+t.Arrow+" "+canvas.Fit(it, fitW)+" ")
		} else {
			c.PutSegs(row, col, seg{Text: " "}, seg{Style: t.Primary, Text: t.Bullet}, seg{Text: " "}, seg{Style: theme.Text, Text: canvas.Fit(it, fitW)})
		}
		row += step
	}
}

// tunnelLabel is the label the desks show for the active tunnel.
func tunnelLabel(e *core.Env, empty string) string {
	l := e.Tunnel.Label
	if l == "" {
		l = e.Tunnel.Target
	}
	if l == "" {
		return empty
	}
	return l
}

func onOff(b bool) string { return pick(b, "ON", "OFF") }

// renderMain is the bash draw_main_dashboard.
func (m *Model) renderMain(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	sel := m.mainSel
	tun := tunnelLabel(e, "STANDBY [Press c to Connect]")
	if e.Tunnel.Target != "" && e.Tunnel.SSHPort != "" && e.Tunnel.SSHPort != "22" {
		tun += ":" + e.Tunnel.SSHPort
	}
	pg := m.pgState()

	for r := 0; r < 3; r++ {
		c.Fill(r, 0, cols, theme.BgHero)
	}
	h := theme.BgHero
	c.PutSegs(0, 2,
		seg{Style: h + t.Primary, Text: "✦ SSH-VAULT CLIENT DASHBOARD"},
		seg{Style: h, Text: "   "},
		seg{Style: h + theme.White, Text: e.S.Avatar + " " + e.S.Username + "@" + e.S.Device})
	c.PutSegs(1, 2,
		seg{Style: h + t.Accent, Text: "Door 1: OPEN (lock " + idleText(e.S.IdleLockMinutes) + ")"},
		seg{Style: h + theme.Muted, Text: "  │  Host:"},
		seg{Style: h, Text: " "},
		seg{Style: h + pick(e.Tunnel.Target != "", theme.OK, t.Alt), Text: canvas.Fit(tun, 28)},
		seg{Style: h + theme.Muted, Text: "  │  DB:"},
		seg{Style: h, Text: " "},
		seg{Style: h + pgColor(pg), Text: pg})
	c.PutSegs(2, 2,
		seg{Style: h + theme.Muted, Text: "Bio:"},
		seg{Style: h, Text: " "},
		seg{Style: h + theme.Text, Text: canvas.Fit(e.S.Bio, cols-38)},
		seg{Style: h + theme.Muted, Text: "  │  Security Alerts:"},
		seg{Style: h, Text: " "},
		seg{Style: h + alertColor(m.alerts()), Text: fmt.Sprint(m.alerts())})

	gap := 2
	colW := (cols - gap) / 2
	rightX := colW + gap
	inner := colW - 4
	mainH := 9
	border := func(i int) string { return pick(sel == i, t.Accent, t.Border) }

	card := func(top, left, idx int, title, open, idle string, lines [3]seg) {
		c.Box(top, left, colW, mainH, title, border(idx), t.Accent)
		if sel == idx {
			c.Put(top+2, left+2, t.BgSel+theme.White, " "+t.Arrow+" "+canvas.Fit(open, inner-2))
		} else {
			c.Put(top+2, left+2, t.Primary, t.Bullet+" "+canvas.Fit(idle, inner-2))
		}
		for i, l := range lines {
			c.Put(top+4+i, left+2, l.Style, canvas.Fit(l.Text, inner))
		}
	}
	card(4, 0, 0, "[1] DATA TRANSFER & HOSTING", "OPEN DATA & HOSTING DESK", "Connect / Host / Download / Stream",
		[3]seg{{Style: theme.Text, Text: "• Passphrase-Sealed .v512 Files"}, {Style: theme.Text, Text: "• Postgres Catalog over SSH Tunnel"}, {Style: t.Alt, Text: "• Push SSH Key & Seal .v512"}})
	card(4, rightX, 1, "[2] REMOTE CONTROL", "OPEN REMOTE TERMINAL DESK", "Encrypted Remote Shell & tmux",
		[3]seg{{Style: theme.Text, Text: "• Multiplexed ChaCha20 + Ed25519"}, {Style: theme.Text, Text: "• Host Approval Gate & Queue"}, {Style: t.Alt, Text: "• Zero Agent-Forwarding & Audit"}})

	sysTop := 4 + mainH + 1
	sysH := m.sysH(lines)
	sysCard := func(left, idx int, title, open, idle string, l [3]seg) {
		c.Box(sysTop, left, colW, sysH, title, border(idx), t.Accent)
		if sel == idx {
			c.Put(sysTop+2, left+2, t.BgSel+theme.White, " "+t.Arrow+" "+canvas.Fit(open, inner-2))
		} else {
			c.Put(sysTop+2, left+2, t.Primary, t.Bullet+" "+canvas.Fit(idle, inner-2))
		}
		for i, s := range l {
			c.Put(sysTop+4+i, left+2, s.Style, canvas.Fit(s.Text, inner))
		}
	}
	sysCard(0, 2, "[3] SECURITY DESK", "OPEN SECURITY COMMAND DESK", "Full SOC / NOC Monitoring",
		[3]seg{{Style: theme.Text, Text: "• Traffic, Ports, Postgres & CPU"}, {Style: theme.Text, Text: "• Re-seal .v512 / New Ed25519"}, {Style: theme.Err, Text: "• Close / Ban / Block / Report"}})
	sysCard(rightX, 3, "[4] SETTINGS & PROFILE", "OPEN SETTINGS & PROFILE", "Customize Appearance & Identity",
		[3]seg{
			{Style: theme.Text, Text: "• Theme: " + e.S.Theme + " | Glyphs: " + e.S.FontStyle},
			{Style: theme.Text, Text: "• User: " + e.S.Username + " | DB: " + e.S.PGUser},
			{Style: theme.Muted, Text: "• Lock: " + idleText(e.S.IdleLockMinutes) + " | Gate: " + onOff(e.S.RequireApproval) + " | v" + core.Version}})

	if sysTop+sysH <= lines-3 {
		if e.Door.Active() {
			drawHintLine(c, lines-3, "A door session is open. Press d to see it.")
		} else if e.Tunnel.Target != "" {
			drawHintLine(c, lines-3, "Connected. Open box 1 for files or 2 for a command line.")
		} else {
			drawHintLine(c, lines-3, "First time: press p, then c. Press ? to learn more.")
		}
	}
	if cols >= 72 {
		drawKeyBar(c, lines-2, "c", "Connect", "p", "Push Key", "k", ".v512", "d", "Doors", "1-4", "Desk", "q", "Lock")
	} else {
		drawKeyBar(c, lines-2, "c", "Connect", "p", "Push Key", "k", ".v512", "d", "Doors", "q", "Lock")
	}
	drawStatus(c, m.status)
}

// sysH is the height of the lower two cards.
func (m *Model) sysH(lines int) int {
	h := lines - (4 + 9 + 1) - 3
	if h < 7 {
		h = 7
	}
	return h
}

// header box shared by the desks: title box rows 0..3 (4 high).
func (m *Model) renderData(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	pg := m.pgState()
	tun := tunnelLabel(e, "Disconnected")
	if e.Tunnel.Target != "" && e.Tunnel.SSHPort != "" && e.Tunnel.SSHPort != "22" {
		tun += " (:" + e.Tunnel.SSHPort + ")"
	}
	c.Box(0, 0, cols, 4, "◈ DATA TRANSFER & POSTGRES HOSTING DESK", t.Border, t.Accent)
	c.PutSegs(1, 3,
		seg{Text: "Host: "}, seg{Style: t.Alt, Text: canvas.Fit(tun, 26)},
		seg{Text: " │ Postgres: "}, seg{Style: pgColor(pg), Text: fmt.Sprintf("%-12s", pg)},
		seg{Text: " │ Alerts: "}, seg{Style: alertColor(m.alerts()), Text: fmt.Sprint(m.alerts())})
	c.PutSegs(2, 3,
		seg{Text: "Encryption: "}, seg{Style: t.Primary, Text: "Passphrase .v512 (XChaCha20)"},
		seg{Text: " │ DB: "}, seg{Style: theme.Muted, Text: e.S.PGUser + "/" + e.S.PGName})

	midH := lines - 7
	leftW := cols * 60 / 100
	rightW := cols - leftW - 1
	c.Box(4, 0, leftW, midH, "TRANSFER & PAIRING OPERATIONS", t.Border, t.Accent)
	step := 2
	if midH-2 < len(dataDesk.items)*2 {
		step = 1
	}
	drawMenu(c, t, dataDesk.items, m.dataSel, 5, 2, leftW-7, step, 4+midH-1)

	c.Box(4, leftW+1, rightW, midH, "LIVE CONNECTION WATCH", t.Alt, t.Accent)
	rc := leftW + 3
	ri := rightW - 4
	c.Put(6, rc, t.Accent, "ControlMaster Socket:")
	if e.Tunnel.Sock != "" {
		c.Put(7, rc, theme.OK, canvas.Fit("MULTIPLEXED ACTIVE", ri))
	} else {
		c.Put(7, rc, theme.Muted, "Standby (Not connected)")
	}
	c.Put(9, rc, t.Accent, "Port & Intruder Guard:")
	exposed := "SAFE (Loopback)"
	if m.st.PGExposed {
		exposed = "EXPOSED 0.0.0.0!"
	}
	c.PutSegs(10, rc, seg{Text: "DB Bind: "}, seg{Style: pick(strings.HasPrefix(exposed, "SAFE"), theme.OK, theme.Err), Text: canvas.Fit(exposed, ri-9)})
	c.Put(12, rc, t.Accent, "Recent Security Events:")
	row := 13
	for _, l := range e.Log.Tail(5) {
		if row >= 4+midH-1 {
			break
		}
		c.Put(row, rc, theme.Muted, canvas.Fit(l, ri))
		row++
	}
	drawHintLine(c, lines-3, dataDesk.hints[m.dataSel])
	drawKeyBar(c, lines-2, "↑/↓", "Select", "Enter", "Execute", "b", "Back", "?", "Help")
	drawStatus(c, m.status)
}

func (m *Model) renderRemote(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	target := e.Tunnel.Target
	if target == "" {
		target = "Prompt on Launch"
	}
	c.Box(0, 0, cols, 4, "◈ REMOTE TERMINAL CONTROL DESK", t.Border, t.Accent)
	c.PutSegs(1, 3,
		seg{Text: "Target Node: "}, seg{Style: t.Alt, Text: fmt.Sprintf("%-22s", target)},
		seg{Text: " │ Approval Gate: "}, seg{Style: pick(e.S.RequireApproval, theme.Warn, theme.OK), Text: fmt.Sprintf("%-10s", pick(e.S.RequireApproval, "ENFORCED", "DIRECT"))})
	c.PutSegs(2, 3,
		seg{Text: "Agent Lock: "}, seg{Style: t.Primary, Text: "ForwardAgent=no"},
		seg{Text: " │ Socket: "}, seg{Style: t.Alt, Text: pick(e.Tunnel.Sock != "", "Multiplexed", "Direct")},
		seg{Text: " │ Alerts: "}, seg{Style: alertColor(m.alerts()), Text: fmt.Sprint(m.alerts())})
	midH := lines - 7
	c.Box(4, 0, cols, midH, "REMOTE CONTROL OPERATIONS", t.Border, t.Accent)
	drawMenu(c, t, remoteDesk.items, m.remoteSel, 6, 3, cols-9, 2, 0)
	drawHintLine(c, lines-3, remoteDesk.hints[m.remoteSel])
	drawKeyBar(c, lines-2, "↑/↓", "Select", "Enter", "Launch", "b", "Back", "?", "Help")
	drawStatus(c, m.status)
}

func (m *Model) renderSecurity(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	pg := m.pgState()
	c.Box(0, 0, cols, 4, "⛨ SECURITY COMMAND DESK (SOC / NOC)", t.Border, t.Accent)
	c.PutSegs(1, 3,
		seg{Text: "Door 1: "}, seg{Style: t.Accent, Text: fmt.Sprintf("%-18s", "OPEN (Argon2id)")},
		seg{Text: " │ SSH FP: "}, seg{Style: t.Alt, Text: canvas.Fit(e.SSHFingerprint(), 24)})
	c.PutSegs(2, 3,
		seg{Text: "Postgres: "}, seg{Style: pgColor(pg), Text: fmt.Sprintf("%-12s", pg)},
		seg{Text: " │ Intrusion Alerts: "}, seg{Style: alertColor(m.alerts()), Text: fmt.Sprint(m.alerts())},
		seg{Text: " │ Lock: "}, seg{Style: t.Primary, Text: idleText(e.S.IdleLockMinutes)})
	midH := lines - 7
	c.Box(4, 0, cols, midH, "SECURITY & CRYPTO CONTROLS", t.Border, t.Accent)
	step := 2
	if midH-2 < len(securityDesk.items)*2 {
		step = 1
	}
	drawMenu(c, t, securityDesk.items, m.secSel, 5, 3, cols-9, step, 4+midH-1)
	drawHintLine(c, lines-3, securityDesk.hints[m.secSel])
	drawKeyBar(c, lines-2, "↑/↓", "Select", "Enter", "Inspect/Execute", "b", "Back", "?", "Help")
	drawStatus(c, m.status)
}

func (m *Model) renderSettings(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	c.Box(0, 0, cols, 5, "⚙ SETTINGS & OPERATOR PROFILE", t.Border, t.Accent)
	c.PutSegs(1, 3, seg{Style: t.Primary, Text: e.S.Avatar}, seg{Text: "  "}, seg{Style: theme.White, Text: e.S.Username},
		seg{Text: " @ "}, seg{Style: t.Alt, Text: e.S.Device})
	c.PutSegs(2, 3, seg{Style: theme.Muted, Text: "Bio:"}, seg{Text: " "}, seg{Style: theme.Text, Text: canvas.Fit(e.S.Bio, cols-12)})
	c.PutSegs(3, 3,
		seg{Style: theme.Muted, Text: "Theme:"}, seg{Text: fmt.Sprintf(" %-9s │ ", e.S.Theme)},
		seg{Style: theme.Muted, Text: "DB:"}, seg{Text: " " + e.S.PGUser + "/" + e.S.PGName + " │ "},
		seg{Style: theme.Muted, Text: "Lock:"}, seg{Text: " "}, seg{Style: pick(e.S.IdleLockMinutes > 0, theme.OK, theme.Warn), Text: idleText(e.S.IdleLockMinutes)},
		seg{Text: " │ "}, seg{Style: theme.Muted, Text: "Gate:"}, seg{Text: " "}, seg{Style: pick(e.S.RequireApproval, theme.Warn, theme.OK), Text: onOff(e.S.RequireApproval)})
	midH := lines - 8
	c.Box(5, 0, cols, midH, "CUSTOMIZATION & PREFERENCES", t.Border, t.Accent)
	step := 2
	if midH-2 < len(settingsDesk.items)*2 {
		step = 1
	}
	drawMenu(c, t, settingsDesk.items, m.setSel, 6, 3, cols-9, step, 5+midH-1)
	drawHintLine(c, lines-3, settingsDesk.hints[m.setSel])
	drawKeyBar(c, lines-2, "↑/↓", "Select", "Enter", "Modify", "b", "Save & Back", "?", "Help")
	drawStatus(c, m.status)
}

// renderAuth is Door 1: the bash auth_gate screen, now asking for the
// passphrase (or setting it up the first time). It draws only from the
// snapshot in m.auth, because a vault may be opening in the background.
func (m *Model) renderAuth(c *canvas.Canvas) {
	a := &m.auth
	t := a.theme
	w, h := 66, 16
	if a.mode == authMigrated {
		h = 18
	}
	if w > c.Cols-2 {
		w = c.Cols - 2
	}
	left := (c.Cols - w) / 2
	top := (c.Rows - h) / 2
	if left < 1 {
		left = 1
	}
	if top < 1 {
		top = 1
	}
	c.Box(top, left, w, h, "✦ SSH-VAULT DOOR 1", t.Border, t.Accent)
	x := left + 3
	hw := w - 6
	c.PutSegs(top+2, x,
		seg{Style: theme.Muted, Text: "Node:"}, seg{Text: " "}, seg{Style: theme.White, Text: canvas.Fit(a.who, hw-30)},
		seg{Text: "   "}, seg{Style: theme.Muted, Text: "Vault:"}, seg{Text: " "},
		seg{Style: pick(a.mode == authUnlock, theme.Warn, t.Accent), Text: a.vaultState()})
	input := func(row int, label string) {
		c.Put(row, x, "", label)
		col := c.Put(row+2, x, t.Primary, "▸ ")
		if a.busy {
			c.Put(row+2, col, theme.Muted, "Checking…")
			return
		}
		col = c.Put(row+2, col, "", strings.Repeat("•", min(len([]rune(a.input)), hw-4)))
		c.Put(row+2, col, theme.White, "█")
	}
	switch a.mode {
	case authMigrateAsk:
		c.Put(top+4, x, t.Accent, "Files from the bash ssh-vault were found.")
		drawHintAt(c, top+5, x, hw, "Migrate moves your settings, saved hosts, SSH key,")
		drawHintAt(c, top+6, x, hw, "database passwords and logs into one locked vault.")
		drawHintAt(c, top+7, x, hw, "Old .v512 keys come too, only to open old files.")
		drawHintAt(c, top+8, x, hw, "Old pairings are not carried over.")
		c.PutSegs(top+10, x, seg{Style: t.Primary, Text: "m"}, seg{Text: "  Migrate my vault"})
		c.PutSegs(top+11, x, seg{Style: t.Primary, Text: "n"}, seg{Text: "  Start fresh (old files stay where they are)"})
	case authTOTPAsk:
		c.Put(top+4, x, t.Accent, "The startup TOTP code is gone in this version.")
		drawHintAt(c, top+5, x, hw, "The passphrase you pick next replaces it.")
		drawHintAt(c, top+7, x, hw, "Delete the old TOTP secret from this device?")
		drawHintAt(c, top+8, x, hw, "Either way, remove SSH-Vault from your authenticator app.")
		c.PutSegs(top+10, x, seg{Style: t.Primary, Text: "y"}, seg{Text: "  Delete it"})
		c.PutSegs(top+11, x, seg{Style: t.Primary, Text: "n"}, seg{Text: "  Keep it in the backup folder"})
	case authCreate:
		if a.step == 0 {
			drawHintAt(c, top+4, x, hw, "Pick a passphrase. It opens ssh-vault on this device.")
			drawHintAt(c, top+5, x, hw, "There is no way to recover it. A few words work well.")
			input(top+7, fmt.Sprintf("Choose a passphrase (at least %d characters):", vault.MinPassphrase))
		} else {
			drawHintAt(c, top+4, x, hw, "Once more, to be sure it was typed right.")
			input(top+7, "Type the passphrase again:")
		}
		drawHintAt(c, top+13, x, hw, "Esc quits without setting anything up.")
	case authMigrated:
		c.Put(top+4, x, theme.OK, "✓ Your vault is ready.")
		for i, l := range a.report {
			if i > 9 {
				break
			}
			c.Put(top+5+i, x, pick(strings.HasPrefix(l, "!"), theme.Warn, theme.Text), canvas.Fit(l, hw))
		}
		c.Put(top+16, x, t.Alt, "Press Enter to open the dashboard...")
	case authNoVaultDry:
		c.Put(top+5, x, theme.Warn, "Dry run: this device has no vault yet.")
		drawHintAt(c, top+7, x, hw, "Start ssh-vault without --dry-run to set up Door 1.")
		drawHintAt(c, top+9, x, hw, "Press Esc to quit.")
	default:
		if a.waiting() {
			if a.locked {
				c.Put(top+5, x, theme.Err, "Locked after 5 wrong passphrases.")
			} else {
				c.Put(top+5, x, theme.Warn, "Wrong passphrase.")
			}
			c.Put(top+7, x, "", "Try again in "+a.remaining()+".")
			drawHintAt(c, top+12, x, hw, "Waiting is set by the app and stays after a restart.")
			drawHintAt(c, top+13, x, hw, "Esc quits.")
			break
		}
		input(top+5, "Enter your passphrase:")
		drawHintAt(c, top+12, x, hw, "5 wrong in a row locks ssh-vault for 15 minutes.")
		drawHintAt(c, top+13, x, hw, "Esc quits. On the dashboard, press ? for help.")
	}
	if a.msg != "" && a.mode != authMigrated {
		c.Put(top+11, x, theme.Err, canvas.Fit(a.msg, hw))
	}
}

// renderTraffic is the live traffic monitor (security desk item 3).
func (m *Model) renderTraffic(c *canvas.Canvas) {
	t := m.env.Theme()
	c.PutSegs(0, 0, seg{Style: t.Alt, Text: "◈ LIVE NETWORK TRAFFIC MONITOR"}, seg{Text: " "}, seg{Style: theme.Muted, Text: "(Press [q] to exit)"})
	c.Put(2, 0, "", fmt.Sprintf("  %-14s %-14s %-14s %s", "INTERFACE", "RX KB/s", "TX KB/s", "TOTAL MB"))
	for i, r := range m.traffic.rows {
		c.PutSegs(3+i, 0,
			seg{Text: fmt.Sprintf("  %-14s ", r.name)},
			seg{Style: t.Alt, Text: fmt.Sprintf("%10d KB/s", r.rxKB)},
			seg{Text: " "},
			seg{Style: t.Accent, Text: fmt.Sprintf("%10d KB/s", r.txKB)},
			seg{Text: fmt.Sprintf(" %8d MB", r.totalMB)})
	}
}
