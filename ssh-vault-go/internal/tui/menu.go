package tui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
)

// The menus behind home items 2 to 4. Home item 1 is the session screen
// (session.go). Every feature of the old desks is reachable from here;
// the wizards themselves are unchanged and live in wizards.go.
//
//	2 Lock or unlock a file    lockMenu
//	3 Remote Control           remoteMenu
//	4 Settings                 settingsMenu
//	    My computers ▸         computersMenu (old desks 1 and 2)
//	    Safety & activity ▸    safetyMenu (old desk 3)
//	    Look ▸, About you ▸, Passphrase & auto-lock ▸
//	    Sessions & remote control

// menuItem is one line of a menu. Exactly one of sub and act is set.
type menuItem struct {
	label string
	value func(m *Model) string // shown after the label, when set
	hint  string                // the Tip line at the bottom
	about []string              // the ABOUT THIS panel, one paragraph each
	key   string                // a letter that also picks it (lower case)
	sub   *menuNode
	act   func(m *Model) (tea.Model, tea.Cmd)
}

// menuNode is one menu screen.
type menuNode struct {
	title string // upper case, for the breadcrumb
	intro string // one plain sentence under the title
	help  string // showHelp topic for ?
	items []menuItem
	panel func(m *Model, put func(style, text string)) // extra status, optional
}

// menuFrame is an open menu and the line chosen in it.
type menuFrame struct {
	node *menuNode
	sel  int
}

// wiz turns a console wizard into a menu action.
func wiz(fn func(m *Model) func(c *Console)) func(m *Model) (tea.Model, tea.Cmd) {
	return func(m *Model) (tea.Model, tea.Cmd) { return m, m.wizard(fn(m)) }
}

// setting runs one of the settings actions (settingsAction in wizards.go).
func setting(i int) func(m *Model) (tea.Model, tea.Cmd) {
	return func(m *Model) (tea.Model, tea.Cmd) { return m, m.settingsAction(i) }
}

var lockMenu = &menuNode{
	title: "LOCK OR UNLOCK A FILE",
	intro: "Lock a file with a passphrase so only people who know it can open it.",
	help:  "lock",
	items: []menuItem{
		{label: "Lock a file", key: "s", act: wiz(func(m *Model) func(*Console) { return m.v512Seal }),
			hint: "Makes a locked copy ending in .v512. The original stays as it is.",
			about: []string{
				"Pick any file and choose a passphrase. A locked copy ending in .v512 is saved next to it, safe to send by email, chat or USB.",
				"Tell the other person the passphrase another way, for example by phone.",
			}},
		{label: "Unlock a file", key: "o", act: wiz(func(m *Model) func(*Console) { return m.v512Open }),
			hint: "Opens a .v512 file. You need the passphrase it was locked with.",
			about: []string{
				"Pick a file that ends in .v512 and type its passphrase. The opened copy is saved next to it, without .v512.",
				"A wrong passphrase, or a file that was changed after it was locked, opens nothing.",
				"An existing file is never overwritten. You are asked for a new name instead.",
			}},
		{label: "Update old locked files", key: "r", act: wiz(func(m *Model) func(*Console) { return m.resealOld }),
			hint: "For .v512 files made by the old (bash) ssh-vault.",
			about: []string{
				"The old bash version of ssh-vault locked files with hidden keys instead of a passphrase.",
				"This opens those old files with the keys your vault brought over, and locks them again with a passphrase you choose.",
				"You only need it if you used the old version.",
			}},
	},
}

var remoteMenu = &menuNode{
	title: "REMOTE CONTROL",
	intro: "Work on another device from this one, or let someone work on this one.",
	help:  "remote",
	items: []menuItem{
		{label: "Get help on this device", act: (*Model).remoteGetHelp,
			hint: "Someone you trust controls this device. You say yes first.",
			about: []string{
				"The helper starts a remote control session on their device and gives you its address and a one-time code.",
				"You type them in here. Nothing happens on this device until you say yes on this screen.",
				"While they are in control a red bar shows on every screen. Press ! at any time to stop it at once.",
			}},
		{label: "Help someone else", act: (*Model).remoteGiveHelp,
			hint: "Starts a session here. The other device must say yes.",
			about: []string{
				"This starts a remote control session on this device. Press a to make a one-time code, and give it to the other person another way, for example by phone.",
				"Once they join and say yes, you can open their command line (h), one that keeps running (t), or run one command (c).",
				"Nobody can take control of this device this way. Only the device that joins can be controlled.",
			}},
		{label: "Time limits & settings", act: setting(9),
			hint: "How long control may last, and other session settings.",
			about: []string{
				"Control of this device ends after 15 idle minutes or 8 hours by default. Change those numbers here.",
				"The same page also has the network settings for sessions. Pressing Enter keeps each value as it is.",
			}},
	},
}

var computersMenu = &menuNode{
	title: "MY COMPUTERS",
	intro: "Computers you log in to with SSH, the classic way: files and command line.",
	help:  "computers",
	panel: (*Model).computersPanel,
	items: []menuItem{
		{label: "Connect to a computer", key: "c", act: wiz(func(m *Model) func(*Console) { return m.connectHost }),
			hint: "Link to a computer. First time? Set it up first (item 2).",
			about: []string{
				"Type the computer's login as name@address, for example matt@192.168.1.20. Press Enter on each question to keep the suggested answer.",
				"Once connected, its files and command line are in this menu.",
			}},
		{label: "Set up a computer", key: "p", act: wiz(func(m *Model) func(*Console) { return m.pushKey }),
			hint: "Once per computer: after this, no password is needed.",
			about: []string{
				"Copies this device's login key to the computer, so it lets you in without a password from now on.",
				"It asks for the computer's normal password one time. If it asks 'Are you sure you want to continue connecting', type yes.",
			}},
		{label: "Disconnect", act: wiz(func(m *Model) func(*Console) { return m.closeTunnel }),
			hint:  "Close the link to the computer.",
			about: []string{"Closes the link that Connect opened. Nothing on either device is deleted."}},
		{label: "Command line", sub: commandMenu,
			hint:  "Type commands on the connected computer.",
			about: []string{"Open the computer's command line, one that keeps running when you leave, or run a single command."}},
		{label: "Files", sub: filesMenu,
			hint:  "Download, play or share files on the computer.",
			about: []string{"See the list of files the computer shares, download one, play music or video from it, or share a file from the computer you are on."}},
		{label: "Permission", sub: permissionMenu,
			hint:  "Ask before others use a computer, and answer requests.",
			about: []string{"A computer can require that other devices ask before they use its command line. Ask, answer, or turn that on and off here."}},
		{label: "Saved computers & keys", act: wiz(func(m *Model) func(*Console) { return m.savedProfiles }),
			hint: "Computers you have used, and this device's login key.",
			about: []string{
				"Lists the computers you have connected to and the fingerprints that prove each one is the same computer as last time.",
				"From there you can remove a saved computer, or see and send this device's login key.",
			}},
		{label: "Database login", sub: databaseMenu,
			hint:  "The database login used for shared file lists.",
			about: []string{"Shared file lists live in a PostgreSQL database. Most people never need to change these."}},
	},
}

var commandMenu = &menuNode{
	title: "COMMAND LINE",
	intro: "Type commands on the connected computer as if you were sitting at it.",
	help:  "computers",
	items: []menuItem{
		{label: "Open its command line", act: wiz(func(m *Model) func(*Console) { return m.remoteShell }),
			hint:  "Type exit to come back.",
			about: []string{"Opens the computer's command line here. Type exit to come back to ssh-vault."}},
		{label: "One that keeps running", act: wiz(func(m *Model) func(*Console) { return m.remoteTmux }),
			hint: "Keeps running if you disconnect. Leave with Ctrl-b then d.",
			about: []string{
				"A command line (tmux) that stays alive on the computer when you leave or lose the connection. Coming back here picks it up where you left it.",
				"Leave it without stopping it: press Ctrl-b, let go, then press d.",
			}},
		{label: "Run one command", act: wiz(func(m *Model) func(*Console) { return m.singleCommand }),
			hint:  "Type one command and see what it prints.",
			about: []string{"Runs a single command on the computer and shows what it printed. Each one is written in the activity log."}},
	},
}

var filesMenu = &menuNode{
	title: "FILES",
	intro: "Files that a computer shares through ssh-vault.",
	help:  "computers",
	items: []menuItem{
		{label: "Browse & download", act: wiz(func(m *Model) func(*Console) { return m.catalogDownload }),
			hint: "See the computer's list; type a number to download.",
			about: []string{
				"Shows the files the connected computer shares. Type a file's ID number to download it.",
				"Locked (.v512) files ask for their passphrase and are unlocked for you.",
			}},
		{label: "Play music or video", act: wiz(func(m *Model) func(*Console) { return m.streamMedia }),
			hint:  "Plays from the computer without downloading first.",
			about: []string{"Plays a shared music or video file straight from the computer. Needs mpv, ffplay or vlc on this device. Locked files can't be played this way."}},
		{label: "Share a file from here", act: wiz(func(m *Model) func(*Console) { return m.hostPublish }),
			hint: "Use this ON the computer that has the file.",
			about: []string{
				"Adds a file or folder on this device to the list other devices can download from. You can lock it with a passphrase as you share it.",
				"Run this on the computer that holds the file and the database.",
			}},
	},
}

var permissionMenu = &menuNode{
	title: "PERMISSION",
	intro: "When it's on, other devices must ask before they use a computer's command line.",
	help:  "computers",
	items: []menuItem{
		{label: "Ask a computer", act: wiz(func(m *Model) func(*Console) { return m.requestControl }),
			hint:  "Ask the computer's owner to let you in.",
			about: []string{"Only needed when the computer has 'Approve others first' turned on. Your request waits until its owner answers."}},
		{label: "Answer requests", act: wiz(func(m *Model) func(*Console) { return m.approvalGate }),
			hint:  "On this computer: say yes or no to requests.",
			about: []string{"Shows requests from other devices that want to use this computer's command line, and lets you approve or deny each one."}},
		{label: "Approve others first", value: func(m *Model) string { return onOff(m.env.S.RequireApproval) }, act: setting(5),
			hint:  "Enter turns it on or off.",
			about: []string{"When ON, other devices must ask (and you must approve) before they use this computer's command line. When OFF, a device with a set-up key can come straight in."}},
	},
}

var databaseMenu = &menuNode{
	title: "DATABASE LOGIN",
	intro: "The PostgreSQL login behind shared file lists. Most people never change it.",
	help:  "computers",
	items: []menuItem{
		{label: "Login when connected", act: setting(6),
			hint:  "The database user, name and password on the computer.",
			about: []string{"The user name, database name and password that ssh-vault uses on a computer once connected. The password is kept in your locked vault."}},
		{label: "Database on this device", act: setting(7),
			hint:  "Used when no computer is connected.",
			about: []string{"The database address ssh-vault uses when you are not connected to a computer, written as postgresql://user@address:port/name."}},
	},
}

var safetyMenu = &menuNode{
	title: "SAFETY & ACTIVITY",
	intro: "Check what's going on, read the log, and act if something looks wrong.",
	help:  "safety",
	panel: (*Model).safetyPanel,
	items: []menuItem{
		{label: "Cut every connection now", act: wiz(func(m *Model) func(*Console) { return m.revokeAll }),
			hint:  "Emergency: closes every link to every computer at once.",
			about: []string{"Closes every link to every computer right away. Use it if you think someone is using a connection who shouldn't be. A session (home item 1) is closed with x on its own screen."}},
		{label: "Check this device", sub: checkMenu,
			hint:  "Connections, network speed, health, database.",
			about: []string{"See what's connected, how fast data is moving, how busy this device is, and whether the database is answering."}},
		{label: "Activity log", act: wiz(func(m *Model) func(*Console) { return m.viewLogs }),
			hint:  "The latest security events and your notes.",
			about: []string{"Shows the latest entries in the security log (unlocks, connections, transfers, blocks) and the incident notes you wrote."}},
		{label: "Write an incident note", act: wiz(func(m *Model) func(*Console) { return m.writeReport }),
			hint:  "Write down something suspicious, for later.",
			about: []string{"Records who or what looked suspicious and what happened, in your incident log. It stays on this device, locked in the vault."}},
		{label: "Block an address", act: wiz(func(m *Model) func(*Console) { return m.blockAddress }),
			hint:  "Stop one IP address from reaching this device.",
			about: []string{"Blocks an IP address. It uses the system firewall when ssh-vault is allowed to, and otherwise adds it to ssh-vault's own block list."}},
		{label: "Make a new login key", act: wiz(func(m *Model) func(*Console) { return m.newLoginKey }),
			hint: "Afterwards, set up each computer again.",
			about: []string{
				"Replaces this device's login key with a new one. Do it if you think the old one leaked.",
				"Computers that knew the old key will ask for a password again, so use Set up a computer (Settings › My computers) on each one afterwards.",
			}},
	},
}

var checkMenu = &menuNode{
	title: "CHECK THIS DEVICE",
	intro: "Look at what this device is doing right now.",
	help:  "safety",
	items: []menuItem{
		{label: "What's connected now", act: wiz(func(m *Model) func(*Console) { return m.portInspector }),
			hint:  "Open connections; close links or stop a program.",
			about: []string{"Lists the programs that are listening and the connections that are open. From there you can close ssh-vault's links, or stop a program by its number (pid)."}},
		{label: "Network speed", act: (*Model).trafficAction,
			hint:  "Live upload and download speed. Press q to stop.",
			about: []string{"Shows how fast data comes in and goes out on each network connection, updated every second. Press q to come back."}},
		{label: "Device health", act: wiz(func(m *Model) func(*Console) { return m.deviceTelemetry }),
			hint:  "Processor, memory and uptime of this or a computer.",
			about: []string{"Shows how busy the processor is, how much memory is used and how long the device has been on. When connected, it shows the computer's instead."}},
		{label: "Database health", act: wiz(func(m *Model) func(*Console) { return m.postgresHealth }),
			hint:  "Is the database answering, and who is using it?",
			about: []string{"Checks that the PostgreSQL database is answering and lists who is connected to it."}},
	},
}

var lookMenu = &menuNode{
	title: "LOOK",
	intro: "How ssh-vault looks on your screen.",
	help:  "settings",
	items: []menuItem{
		{label: "Colors", value: func(m *Model) string { return m.env.S.Theme }, act: setting(0),
			hint:  "Each Enter switches to the next color scheme.",
			about: []string{"Four color schemes: OrangeOS, Cyan, Matrix and Crimson. Press Enter until you like one."}},
		{label: "Symbols", value: func(m *Model) string { return pick(m.env.S.FontStyle == "nerd", "fancy", "plain") }, act: setting(1),
			hint:  "Pick plain if you see boxes or ? instead of symbols.",
			about: []string{"Fancy uses symbols and arrows. Plain uses only ordinary letters, for screens and fonts that can't show the symbols."}},
	},
}

var aboutMenu = &menuNode{
	title: "ABOUT YOU",
	intro: "The name and words shown at the top of the screen.",
	help:  "settings",
	items: []menuItem{
		{label: "Name & device", value: func(m *Model) string { return m.env.S.Username + "@" + m.env.S.Device }, act: setting(2),
			hint:  "Shown on screen and put on new login keys.",
			about: []string{"Your name and this device's name. Other people see the device name when you join their session."}},
		{label: "Bio & badge", act: setting(3),
			hint:  "The short text and badge shown at the top.",
			about: []string{"A short line about you and a badge (a symbol or short word). Just for show."}},
	},
}

var passMenu = &menuNode{
	title: "PASSPHRASE & AUTO-LOCK",
	intro: "The passphrase that opens ssh-vault, and when it locks by itself.",
	help:  "settings",
	items: []menuItem{
		{label: "Change passphrase", act: setting(4),
			hint: "Asks for the current one first.",
			about: []string{
				"Changes the passphrase that opens ssh-vault on this device. You type the current one first.",
				"There is no way to recover a forgotten passphrase, so pick one you will remember. A few words in a row work well.",
			}},
		{label: "Auto-lock time", value: func(m *Model) string { return idleText(m.env.S.IdleLockMinutes) }, act: setting(8),
			hint:  "Locks ssh-vault after this long with no key press.",
			about: []string{"ssh-vault locks itself when you leave it alone for this many minutes. You can set 1 to 1440 minutes, or never."}},
	},
}

var settingsMenu = &menuNode{
	title: "SETTINGS",
	intro: "Your computers, safety tools, and how ssh-vault looks and locks.",
	help:  "settings",
	items: []menuItem{
		{label: "My computers", sub: computersMenu,
			hint:  "Connect to your own computers: files, command line.",
			about: []string{"The classic way to reach computers you own: log in with SSH, download and share files, and use their command line."}},
		{label: "Safety & activity", sub: safetyMenu,
			hint:  "Activity log, connections, block an address.",
			about: []string{"See what's connected, read the activity log, cut every connection, block an address or make a new login key."}},
		{label: "Look", sub: lookMenu,
			hint:  "Colors and symbols.",
			about: []string{"Change the colors, or switch to plain letters if symbols don't show right."}},
		{label: "About you", sub: aboutMenu,
			hint:  "Your name, device name, bio and badge.",
			about: []string{"The name and short text shown at the top of every screen."}},
		{label: "Passphrase & auto-lock", sub: passMenu,
			hint:  "Change the passphrase, or when ssh-vault locks itself.",
			about: []string{"Change the passphrase that opens ssh-vault, and how long it waits before locking itself."}},
		{label: "Sessions & remote control", act: setting(9),
			hint: "Network port, code time, key changes, control limits.",
			about: []string{
				"Settings for sessions (home items 1 and 3): which network port to use, how long a code works, how often keys change, and how long remote control may last.",
				"Pressing Enter keeps each value. Changes apply to the next session.",
			}},
	},
}

// homeTargets are what home items 2 to 4 open.
var homeMenus = [...]*menuNode{nil, lockMenu, remoteMenu, settingsMenu}

// openMenu opens a menu from the home screen.
func (m *Model) openMenu(n *menuNode) (tea.Model, tea.Cmd) {
	m.menu = []menuFrame{{node: n}}
	m.scr = scrMenu
	return m, m.gather()
}

func (m *Model) topMenu() *menuFrame {
	if len(m.menu) == 0 {
		return nil
	}
	return &m.menu[len(m.menu)-1]
}

// menuBack goes up one level, or home from the top.
func (m *Model) menuBack() (tea.Model, tea.Cmd) {
	if len(m.menu) > 0 {
		m.menu = m.menu[:len(m.menu)-1]
	}
	if len(m.menu) == 0 {
		_ = m.env.SaveSettings()
		m.scr = scrMain
	}
	return m, m.gather()
}

func (m *Model) menuKey(name string) (tea.Model, tea.Cmd) {
	f := m.topMenu()
	if f == nil {
		m.scr = scrMain
		return m, nil
	}
	n := len(f.node.items)
	switch name {
	case "UP", "k", "K":
		f.sel = (f.sel - 1 + n) % n
	case "DOWN", "j", "J":
		f.sel = (f.sel + 1) % n
	case "b", "B", "ESC", "q", "Q", "QUIT", "LEFT", "h", "H", "BACKSPACE":
		return m.menuBack()
	case "?":
		return m, m.wizard(func(c *Console) { showHelp(c, f.node.help, m.env.P.Downloads) })
	case "ENTER", "RIGHT", "l", "L":
		return m.menuPick(f.sel)
	default:
		if len(name) == 1 && name[0] >= '1' && name[0] <= '9' {
			if i := int(name[0] - '1'); i < n {
				f.sel = i
				return m.menuPick(i)
			}
			return m, nil
		}
		for i, it := range f.node.items {
			if it.key != "" && strings.EqualFold(name, it.key) {
				f.sel = i
				return m.menuPick(i)
			}
		}
	}
	return m, nil
}

func (m *Model) menuPick(i int) (tea.Model, tea.Cmd) {
	it := m.topMenu().node.items[i]
	if it.sub != nil {
		m.menu = append(m.menu, menuFrame{node: it.sub})
		return m, nil
	}
	return it.act(m)
}

// --- actions that aren't a plain wizard ---

func (m *Model) trafficAction() (tea.Model, tea.Cmd) {
	if telemetry.NetDevReadable() {
		return m, m.startTraffic()
	}
	return m, m.wizard(func(c *Console) { c.Warn("This device doesn't let ssh-vault read network speeds (/proc/net/dev).") })
}

// remoteGetHelp joins a helper's remote control session (the j key on the
// session screen).
func (m *Model) remoteGetHelp() (tea.Model, tea.Cmd) {
	m.scr = scrSession
	tick := m.startDoorTick()
	if m.env.Door.Active() {
		m.setStatus("A session is already open. This is its screen.")
		return m, tick
	}
	return m, tea.Batch(tick, m.wizard(m.joinWizard))
}

// remoteGiveHelp opens a remote control session here (the r key on the
// session screen).
func (m *Model) remoteGiveHelp() (tea.Model, tea.Cmd) {
	m.scr = scrSession
	tick := m.startDoorTick()
	if m.env.Door.Active() {
		m.setStatus("A session is already open. Close it with x first.")
		return m, tick
	}
	_, cmd := m.sessionKey("r")
	return m, tea.Batch(tick, cmd)
}

// --- drawing ---

func menuLabel(m *Model, it menuItem) string {
	l := it.label
	if it.value != nil {
		l += " · " + it.value(m)
	}
	if it.sub != nil {
		l += " ›"
	}
	return l
}

// wrap breaks text into lines of at most width runes, on spaces.
func wrap(text string, width int) []string {
	if width < 8 {
		width = 8
	}
	var out []string
	line := ""
	for _, w := range strings.Fields(text) {
		switch {
		case line == "":
			line = w
		case len([]rune(line))+1+len([]rune(w)) <= width:
			line += " " + w
		default:
			out = append(out, line)
			line = w
		}
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

func (m *Model) renderMenu(c *canvas.Canvas) {
	e, t := m.env, m.env.Theme()
	cols, lines := c.Cols, c.Rows
	f := m.topMenu()
	if f == nil {
		return
	}
	n := f.node
	crumbs := make([]string, len(m.menu))
	for i, fr := range m.menu {
		crumbs[i] = fr.node.title
	}
	c.Box(0, 0, cols, 4, "⚙ "+strings.Join(crumbs, " › "), t.Border, t.Accent)
	c.Put(1, 3, theme.Text, canvas.Fit(n.intro, cols-6))
	c.PutSegs(2, 3,
		seg{Style: theme.Muted, Text: "Computer: "}, seg{Style: pick(e.Tunnel.Target != "", theme.OK, theme.Muted), Text: canvas.Fit(tunnelLabel(e, "none"), 18)},
		seg{Style: theme.Muted, Text: " │ Session: "}, seg{Style: pick(e.Door.Active(), theme.OK, theme.Muted), Text: pick(e.Door.Active(), "open", "none")},
		seg{Style: theme.Muted, Text: " │ Warnings: "}, seg{Style: alertColor(m.alerts()), Text: fmt.Sprint(m.alerts())})

	midH := lines - 7
	leftW := cols * 55 / 100
	rightW := cols - leftW - 1
	c.Box(4, 0, leftW, midH, "CHOOSE", t.Border, t.Accent)
	labels := make([]string, len(n.items))
	for i, it := range n.items {
		labels[i] = fmt.Sprintf("%d %s", i+1, menuLabel(m, it))
	}
	step := 2
	if midH-2 < len(labels)*2 {
		step = 1
	}
	drawMenu(c, t, labels, f.sel, 5, 1, leftW-6, step, 4+midH-1)

	c.Box(4, leftW+1, rightW, midH, "ABOUT THIS", t.Alt, t.Accent)
	rc, ri, stop := leftW+3, rightW-4, 4+midH-1
	row := 6
	put := func(style, text string) {
		if row < stop {
			c.Put(row, rc, style, canvas.Fit(text, ri))
		}
		row++
	}
	it := n.items[f.sel]
	for i, para := range it.about {
		if i > 0 {
			row++
		}
		for _, l := range wrap(para, ri) {
			put(theme.Text, l)
		}
	}
	if n.panel != nil && row+2 < stop {
		row++
		n.panel(m, put)
	}

	drawHintLine(c, lines-3, it.hint)
	drawKeyBar(c, lines-2, "↑/↓", "Choose", "Enter", "Open", "b", "Back", "?", "Help")
	drawStatus(c, m.status)
}

// computersPanel is the old Data desk's live watch.
func (m *Model) computersPanel(put func(style, text string)) {
	e, t := m.env, m.env.Theme()
	put(t.Accent, "Right now:")
	put(pick(e.Tunnel.Sock != "", theme.OK, theme.Muted), "Link: "+pick(e.Tunnel.Sock != "", "open", "not connected"))
	pg := m.pgState()
	put(pgColor(pg), "Database: "+pg)
	if m.st.PGExposed {
		put(theme.Err, "! Database open to the whole network")
	}
}

// safetyPanel shows the newest security events.
func (m *Model) safetyPanel(put func(style, text string)) {
	t := m.env.Theme()
	put(t.Accent, "Latest events:")
	tail := m.env.Log.Tail(5)
	if len(tail) == 0 {
		put(theme.Muted, "None yet.")
	}
	for _, l := range tail {
		put(theme.Muted, l)
	}
}

// sessionTitle names the session screen by what it's for.
func sessionTitle(mode string) string {
	if mode == door.ModeControl {
		return "⇄ REMOTE CONTROL"
	}
	return "⇄ SEND OR RECEIVE FILES"
}
