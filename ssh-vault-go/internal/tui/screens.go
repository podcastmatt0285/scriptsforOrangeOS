package tui

import (
	"fmt"
	"strings"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

// Minimum size, as in the bash get_term_size.
const (
	minCols  = 64
	minLines = 22
)

type seg = canvas.Seg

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

// renderMain is the home screen: four boxes, one per everyday job, laid
// out like the bash draw_main_dashboard.
func (m *Model) renderMain(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	sel := m.mainSel
	comp := tunnelLabel(e, "none")
	if e.Tunnel.Target != "" && e.Tunnel.SSHPort != "" && e.Tunnel.SSHPort != "22" {
		comp += ":" + e.Tunnel.SSHPort
	}
	sess := "none"
	if e.Door.Active() {
		sess = "open"
		if v := e.Door.View(); v.Mode == door.ModeControl {
			sess = "remote control"
		}
	}

	for r := 0; r < 3; r++ {
		c.Fill(r, 0, cols, theme.BgHero)
	}
	h := theme.BgHero
	c.PutSegs(0, 2,
		seg{Style: h + t.Primary, Text: "✦ SSH-VAULT"},
		seg{Style: h, Text: "   "},
		seg{Style: h + theme.White, Text: e.S.Avatar + " " + e.S.Username + "@" + e.S.Device})
	c.PutSegs(1, 2,
		seg{Style: h + t.Accent, Text: "Unlocked (locks after " + idleText(e.S.IdleLockMinutes) + ")"},
		seg{Style: h + theme.Muted, Text: "  │  Session:"},
		seg{Style: h, Text: " "},
		seg{Style: h + pick(e.Door.Active(), theme.OK, t.Alt), Text: sess},
		seg{Style: h + theme.Muted, Text: "  │  Computer:"},
		seg{Style: h, Text: " "},
		seg{Style: h + pick(e.Tunnel.Target != "", theme.OK, t.Alt), Text: canvas.Fit(comp, 20)})
	c.PutSegs(2, 2,
		seg{Style: h + theme.Muted, Text: "Bio:"},
		seg{Style: h, Text: " "},
		seg{Style: h + theme.Text, Text: canvas.Fit(e.S.Bio, cols-31)},
		seg{Style: h + theme.Muted, Text: "  │  Warnings:"},
		seg{Style: h, Text: " "},
		seg{Style: h + alertColor(m.alerts()), Text: fmt.Sprint(m.alerts())})

	gap := 2
	colW := (cols - gap) / 2
	rightX := colW + gap
	inner := colW - 4
	border := func(i int) string { return pick(sel == i, t.Accent, t.Border) }
	card := func(top, left, height, idx int, title, summary string, l [3]seg) {
		c.Box(top, left, colW, height, title, border(idx), t.Accent)
		if sel == idx {
			c.Put(top+2, left+2, t.BgSel+theme.White, " "+t.Arrow+" "+canvas.Fit(summary, inner-2))
		} else {
			c.Put(top+2, left+2, t.Primary, t.Bullet+" "+canvas.Fit(summary, inner-2))
		}
		for i, s := range l {
			c.Put(top+4+i, left+2, s.Style, canvas.Fit(s.Text, inner))
		}
	}
	mainH := 9
	card(4, 0, mainH, 0, "[1] SEND OR RECEIVE FILES", "Start or join a session",
		[3]seg{{Style: theme.Text, Text: "• Send to a nearby device"}, {Style: theme.Text, Text: "• Join with a one-time code"}, {Style: t.Alt, Text: "• Both sides OK every file"}})
	card(4, rightX, mainH, 1, "[2] LOCK OR UNLOCK A FILE", "Passphrase-lock any file",
		[3]seg{{Style: theme.Text, Text: "• Safe to send by any route"}, {Style: theme.Text, Text: "• Unlock files sent to you"}, {Style: t.Alt, Text: "• Update old locked files"}})

	sysTop := 4 + mainH + 1
	sysH := m.sysH(lines)
	card(sysTop, 0, sysH, 2, "[3] REMOTE CONTROL", "Help or get help",
		[3]seg{{Style: theme.Text, Text: "• Get help on this device"}, {Style: theme.Text, Text: "• Help a device that agrees"}, {Style: theme.Warn, Text: "• Press ! anytime to stop"}})
	card(sysTop, rightX, sysH, 3, "[4] SETTINGS", "Everything else",
		[3]seg{
			{Style: theme.Text, Text: "• My computers & safety"},
			{Style: theme.Text, Text: "• Locks after " + idleText(e.S.IdleLockMinutes)},
			{Style: theme.Muted, Text: "• Version " + core.Version}})

	if sysTop+sysH <= lines-3 {
		switch {
		case e.Door.Active():
			drawHintLine(c, lines-3, "A session is open. Press d to see it.")
		case e.Tunnel.Target != "":
			drawHintLine(c, lines-3, "Connected. Its files are in Settings › My computers.")
		default:
			drawHintLine(c, lines-3, "New here? Press 1 to share a file, or ? for a short guide.")
		}
	}
	if cols >= 72 {
		drawKeyBar(c, lines-2, "1-4", "Open", "↑↓←→", "Move", "Enter", "Open", "?", "Help", "q", "Lock & quit")
	} else {
		drawKeyBar(c, lines-2, "1-4", "Open", "Enter", "Open", "?", "Help", "q", "Lock & quit")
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
		c.Put(top+16, x, t.Alt, "Press Enter to open ssh-vault...")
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
		drawHintAt(c, top+13, x, hw, "Esc quits. Inside, press ? on any screen for help.")
	}
	if a.msg != "" && a.mode != authMigrated {
		c.Put(top+11, x, theme.Err, canvas.Fit(a.msg, hw))
	}
}

// renderTraffic is the live network speed screen (Settings › Safety › Check).
func (m *Model) renderTraffic(c *canvas.Canvas) {
	t := m.env.Theme()
	c.PutSegs(0, 0, seg{Style: t.Alt, Text: "◈ NETWORK SPEED, LIVE"}, seg{Text: " "}, seg{Style: theme.Muted, Text: "(press q to go back)"})
	c.Put(2, 0, "", fmt.Sprintf("  %-14s %-14s %-14s %s", "CONNECTION", "IN KB/s", "OUT KB/s", "TOTAL MB"))
	for i, r := range m.traffic.rows {
		c.PutSegs(3+i, 0,
			seg{Text: fmt.Sprintf("  %-14s ", r.name)},
			seg{Style: t.Alt, Text: fmt.Sprintf("%10d KB/s", r.rxKB)},
			seg{Text: " "},
			seg{Style: t.Accent, Text: fmt.Sprintf("%10d KB/s", r.txKB)},
			seg{Text: fmt.Sprintf(" %8d MB", r.totalMB)})
	}
}
