// Package tui is the ssh-vault dashboard: Door 1 (the passphrase screen),
// the main dashboard and the four desks, drawn like the bash version, with
// the plain-terminal wizards it ran between screens.
package tui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

type screen int

const (
	scrAuth screen = iota
	scrMain
	scrData
	scrRemote
	scrSecurity
	scrSettings
	scrTraffic
	scrSession
)

type authMode int

const (
	authUnlock     authMode = iota // ask for the passphrase
	authCreate                     // first run: choose it (step 0), confirm (step 1)
	authMigrateAsk                 // bash files found: migrate or start fresh
	authTOTPAsk                    // migrating: delete the old TOTP secret?
	authMigrated                   // migration result, Enter continues
	authNoVaultDry                 // --dry-run with no vault to open
)

// maxPassphrase bounds what Door 1 accepts, so a stuck key can't grow the
// input without end.
const maxPassphrase = 1024

type authState struct {
	mode       authMode
	who        string      // user@device, copied so drawing never reads Env
	theme      theme.Theme // copied for the same reason
	input      string
	step       int
	first      string
	migrate    bool
	deleteTOTP bool
	busy       bool
	msg        string
	waitUntil  time.Time
	locked     bool
	report     []string
}

func (a *authState) waiting() bool { return time.Now().Before(a.waitUntil) }

func (a *authState) remaining() string {
	d := time.Until(a.waitUntil).Round(time.Second)
	if d < 0 {
		d = 0
	}
	if d >= time.Minute {
		return fmt.Sprintf("%d:%02d", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d s", int(d.Seconds()))
}

func (a *authState) vaultState() string {
	switch a.mode {
	case authUnlock:
		return "LOCKED"
	case authMigrated:
		return "OPEN"
	case authNoVaultDry:
		return "NONE"
	}
	return "NEW"
}

type trafficRow struct {
	name       string
	rxKB, txKB int64
	totalMB    int64
}

type trafficState struct {
	rows []trafficRow
	prev map[string][2]uint64
}

// Model is the running dashboard. It is used by pointer so the console
// wizards, which run inside the event loop, can change it directly.
type Model struct {
	env *core.Env
	scr screen

	mainSel, dataSel, remoteSel, secSel, setSel int

	status  statusLine
	st      core.Status
	stKnown bool
	gen     int

	w, h int

	auth    authState
	traffic trafficState
	sess    sessState

	// consoleQueued is set when a key hands the terminal to a wizard.
	consoleQueued bool
	// inConsole is set while a wizard has the terminal; idle lock waits.
	inConsole bool
	lastKey   time.Time

	// ExitCode is what main should exit with (130 after Ctrl-C at Door 1).
	ExitCode int
	// FailMessage is printed by main after the TUI closes.
	FailMessage string
}

// New prepares Door 1: unlock, first-run setup, or Migrate my vault.
func New(env *core.Env) (*Model, error) {
	m := &Model{env: env, scr: scrAuth, w: 84, h: 26, lastKey: time.Now()}
	m.resetAuth("")
	return m, nil
}

// resetAuth puts Door 1 in the right state for what is on disk.
func (m *Model) resetAuth(msg string) {
	e := m.env
	a := authState{who: e.S.Username + "@" + e.S.Device, theme: e.Theme(), msg: msg}
	switch {
	case e.HasVault():
		a.mode = authUnlock
		if locked, until := e.Lockout().Locked(time.Now()); locked {
			a.waitUntil, a.locked = until, true
		}
	case e.DryRun:
		a.mode = authNoVaultDry
	case e.CanMigrate():
		a.mode = authMigrateAsk
	default:
		a.mode = authCreate
	}
	m.auth = a
}

// lock closes Door 1 and goes back to the passphrase screen.
func (m *Model) lock(why string) {
	m.env.Security("AUTH", why)
	m.env.Lock()
	m.scr = scrAuth
	m.status = statusLine{}
	m.stKnown = false
	m.gen++ // drop any status check still running
	m.sess = sessState{ticking: m.sess.ticking}
	m.resetAuth("")
}

// --- messages ---

type statusMsg struct {
	gen  int
	sock string
	st   core.Status
}

type tickMsg struct{}
type trafficTickMsg struct{}
type consoleDoneMsg struct{}
type waitTickMsg struct{}

type unlockDoneMsg struct {
	v   *vault.Vault
	err error
}

type setupDoneMsg struct {
	err    error
	report *core.MigrateReport
}

func waitTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return waitTickMsg{} })
}

const statusEvery = 10 * time.Second

func tick() tea.Cmd {
	return tea.Tick(statusEvery, func(time.Time) tea.Msg { return tickMsg{} })
}

func trafficTick() tea.Cmd {
	return tea.Tick(time.Second, func(time.Time) tea.Msg { return trafficTickMsg{} })
}

// gather checks Postgres, the tunnel and the intrusion signals in the
// background, on copies of the state.
func (m *Model) gather() tea.Cmd {
	m.gen++
	gen := m.gen
	tun := m.env.Tunnel
	uri := m.env.ActivePGURI()
	fallback := m.env.S.PGURL
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		return statusMsg{gen: gen, sock: tun.Sock, st: core.Gather(ctx, tun, uri, fallback)}
	}
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd {
	cmds := []tea.Cmd{tick()}
	if m.auth.waiting() {
		cmds = append(cmds, waitTick())
	}
	if m.scr != scrAuth {
		cmds = append(cmds, m.gather())
	}
	return tea.Batch(cmds...)
}

// idleLimit is how long without a key press before Door 1 closes (0 = never).
func (m *Model) idleLimit() time.Duration {
	if n := m.env.S.IdleLockMinutes; n > 0 {
		return time.Duration(n) * time.Minute
	}
	return 0
}

func (m *Model) pgState() string {
	if !m.stKnown {
		return "CHECKING"
	}
	return m.st.PG
}

func (m *Model) alerts() int { return m.st.Alerts }

func (m *Model) setStatus(text string) {
	m.status = statusLine{style: theme.OK, text: text}
}

// run hands the terminal to a console wizard, then redraws.
func (m *Model) run(clear bool, fn func(c *Console)) tea.Cmd {
	m.consoleQueued = true
	m.inConsole = true
	con := newConsole(m.env.Theme(), func(c *Console) {
		if clear {
			c.Clear()
		}
		fn(c)
	})
	return tea.Exec(con, func(error) tea.Msg { return consoleDoneMsg{} })
}

// wizard is the common "exit_tui; clear; action; pause_screen; enter_tui".
func (m *Model) wizard(fn func(c *Console)) tea.Cmd {
	return m.run(true, func(c *Console) {
		fn(c)
		c.Pause()
	})
}

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case statusMsg:
		if msg.gen == m.gen {
			m.st, m.stKnown = msg.st, true
			if msg.st.TunnelGone && m.env.Tunnel.Sock == msg.sock && msg.sock != "" {
				_ = os.Remove(msg.sock)
				m.env.Tunnel = sshx.Tunnel{}
			}
		}
		return m, nil
	case tickMsg:
		if m.scr == scrAuth {
			return m, tick()
		}
		// A host's use of this device (Door 3) counts as use, so the
		// idle lock waits while the person lets it work here.
		last := m.lastKey
		if u := m.env.ControlLastUse(); u.After(last) {
			last = u
		}
		if lim := m.idleLimit(); lim > 0 && !m.inConsole && time.Since(last) >= lim {
			m.lock(fmt.Sprintf("Locked after %d idle minutes", m.env.S.IdleLockMinutes))
			return m, tick()
		}
		cmds := []tea.Cmd{m.gather(), tick()}
		if m.env.Door != nil {
			cmds = append(cmds, m.startDoorTick())
		}
		return m, tea.Batch(cmds...)
	case consoleDoneMsg:
		m.inConsole = false
		m.lastKey = time.Now()
		if m.scr == scrAuth {
			return m, nil
		}
		if m.env.Door != nil || m.scr == scrSession {
			return m, tea.Batch(m.gather(), m.startDoorTick())
		}
		return m, m.gather()
	case doorTickMsg:
		return m.doorTicked()
	case waitTickMsg:
		if m.scr == scrAuth && m.auth.waiting() {
			return m, waitTick()
		}
		m.auth.locked = false
		return m, nil
	case unlockDoneMsg:
		return m.unlockDone(msg)
	case setupDoneMsg:
		return m.setupDone(msg)
	case trafficTickMsg:
		if m.scr != scrTraffic {
			return m, nil
		}
		m.sampleTraffic()
		return m, trafficTick()
	case tea.KeyMsg:
		// Fast typing or a held key can arrive as several runes in one
		// message; bash read them one at a time, so do the same. Keys
		// after one that opens a wizard are dropped, as that wizard
		// takes over the terminal.
		if msg.Type == tea.KeyRunes && len(msg.Runes) > 1 && !msg.Paste && m.scr != scrAuth {
			var cmds []tea.Cmd
			m.consoleQueued = false
			for _, r := range msg.Runes {
				_, cmd := m.key(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
				cmds = append(cmds, cmd)
				if m.consoleQueued {
					break
				}
			}
			return m, tea.Sequence(cmds...)
		}
		return m.key(msg)
	}
	return m, nil
}

// keyName maps a key press to the names the bash read_key produced.
func keyName(k tea.KeyMsg) string {
	switch k.Type {
	case tea.KeyUp:
		return "UP"
	case tea.KeyDown:
		return "DOWN"
	case tea.KeyLeft:
		return "LEFT"
	case tea.KeyRight:
		return "RIGHT"
	case tea.KeyEnter:
		return "ENTER"
	case tea.KeyEsc:
		return "ESC"
	case tea.KeyCtrlC:
		return "QUIT"
	case tea.KeyBackspace:
		return "BACKSPACE"
	case tea.KeyRunes:
		return string(k.Runes)
	case tea.KeySpace:
		return " "
	}
	return ""
}

func (m *Model) key(k tea.KeyMsg) (tea.Model, tea.Cmd) {
	name := keyName(k)
	m.lastKey = time.Now()
	if m.scr == scrAuth {
		return m.authKey(name, k)
	}
	// A question from the door (let X in, allow this upload) takes y or n
	// first, whatever screen is up.
	if m.questionKey(name) {
		return m, nil
	}
	// ! ends a host's control of this device at once, on any screen.
	if m.controlKey(name) {
		return m, nil
	}
	// The bash STATUS_MSG was shown once and then cleared.
	m.status = statusLine{}
	switch m.scr {
	case scrMain:
		return m.mainKey(name)
	case scrData:
		return m.deskKey(name, &m.dataSel, len(dataDesk.items), "data", m.dataAction)
	case scrRemote:
		return m.deskKey(name, &m.remoteSel, len(remoteDesk.items), "remote", m.remoteAction)
	case scrSecurity:
		return m.deskKey(name, &m.secSel, len(securityDesk.items), "security", m.securityAction)
	case scrSettings:
		if isBack(name) {
			_ = m.env.SaveSettings()
		}
		return m.deskKey(name, &m.setSel, len(settingsDesk.items), "settings", m.settingsAction)
	case scrSession:
		return m.sessionKey(name)
	case scrTraffic:
		if name == "q" || name == "Q" || name == "QUIT" {
			m.scr = scrSecurity
			return m, m.gather()
		}
	}
	return m, nil
}

func isBack(name string) bool {
	switch name {
	case "b", "B", "ESC", "q", "Q", "QUIT":
		return true
	}
	return false
}

func (m *Model) authKey(name string, k tea.KeyMsg) (tea.Model, tea.Cmd) {
	e := m.env
	a := &m.auth
	if name == "QUIT" {
		if a.busy {
			return m, nil // a vault is being written; let it finish
		}
		m.ExitCode = 130
		return m, tea.Quit
	}
	if a.busy {
		return m, nil
	}
	if name == "ESC" && a.mode != authMigrated {
		return m, tea.Quit
	}
	switch a.mode {
	case authNoVaultDry:
		return m, nil
	case authMigrateAsk:
		switch name {
		case "m", "M":
			a.migrate, a.msg = true, ""
			a.mode = authCreate
			if _, err := os.Stat(e.P.LegacyTOTP); err == nil {
				a.mode = authTOTPAsk
			}
		case "n", "N":
			a.migrate, a.msg, a.mode = false, "", authCreate
		}
		return m, nil
	case authTOTPAsk:
		switch name {
		case "y", "Y":
			a.deleteTOTP, a.mode = true, authCreate
		case "n", "N":
			a.deleteTOTP, a.mode = false, authCreate
		}
		return m, nil
	case authMigrated:
		if name == "ENTER" {
			return m.enterMain("✦ Unlocked. Press ? for help.")
		}
		return m, nil
	case authUnlock:
		if a.waiting() {
			return m, nil
		}
	}
	switch name {
	case "ENTER":
		return m.authEnter()
	case "BACKSPACE":
		if r := []rune(a.input); len(r) > 0 {
			a.input = string(r[:len(r)-1])
		}
	default:
		if k.Type == tea.KeyRunes || k.Type == tea.KeySpace {
			add := string(k.Runes)
			if k.Type == tea.KeySpace {
				add = " "
			}
			if len([]rune(a.input))+len([]rune(add)) <= maxPassphrase {
				a.input += add
			}
		}
	}
	return m, nil
}

// authEnter acts on Enter at Door 1: check, choose or confirm.
func (m *Model) authEnter() (tea.Model, tea.Cmd) {
	e := m.env
	a := &m.auth
	pass := a.input
	a.input = ""
	if pass == "" {
		return m, nil
	}
	if a.mode == authUnlock {
		a.busy, a.msg = true, ""
		path := e.P.Vault
		return m, func() tea.Msg {
			v, err := core.CheckPassphrase(path, []byte(pass))
			return unlockDoneMsg{v: v, err: err}
		}
	}
	// authCreate
	if a.step == 0 {
		if len(pass) < vault.MinPassphrase {
			a.msg = fmt.Sprintf("✗ Too short: use at least %d characters.", vault.MinPassphrase)
			return m, nil
		}
		a.first, a.step, a.msg = pass, 1, ""
		return m, nil
	}
	if pass != a.first {
		a.first, a.step = "", 0
		a.msg = "✗ The two didn't match. Choose it again."
		return m, nil
	}
	a.first, a.busy, a.msg = "", true, ""
	migrate, opt := a.migrate, core.MigrateOptions{DeleteTOTP: a.deleteTOTP}
	return m, func() tea.Msg {
		if migrate {
			r, err := e.Migrate([]byte(pass), opt)
			return setupDoneMsg{err: err, report: &r}
		}
		return setupDoneMsg{err: e.Create([]byte(pass))}
	}
}

func (m *Model) unlockDone(msg unlockDoneMsg) (tea.Model, tea.Cmd) {
	e := m.env
	a := &m.auth
	a.busy = false
	now := time.Now()
	r := e.FinishUnlock(msg.v, msg.err, now)
	if r.Err == nil {
		e.Security("AUTH", "Door 1 unlocked by "+e.S.Username+"@"+e.S.Device)
		status := "✦ Unlocked. New? Press p, then c. ? = help."
		if r.FailsBefore > 0 {
			status = fmt.Sprintf("! %d wrong passphrase(s) were tried since your last unlock.", r.FailsBefore)
		}
		return m.enterMain(status)
	}
	if !errors.Is(r.Err, vault.ErrWrongPassphrase) {
		a.msg = "✗ " + r.Err.Error()
		return m, nil
	}
	a.waitUntil, a.locked = now.Add(r.Wait), r.Locked
	a.msg = ""
	if r.Wait > 0 {
		return m, waitTick()
	}
	return m, nil
}

func (m *Model) setupDone(msg setupDoneMsg) (tea.Model, tea.Cmd) {
	e := m.env
	a := &m.auth
	a.busy = false
	if !e.Unlocked() {
		a.step = 0
		if msg.err != nil {
			a.msg = "✗ " + msg.err.Error()
		}
		return m, nil
	}
	if msg.report == nil {
		return m.enterMain("✦ Door 1 is set up. New? Press p, then c. ? = help.")
	}
	r := msg.report
	key := "kept"
	if !r.SSHKey {
		key = "a new one was made"
	}
	lines := []string{
		fmt.Sprintf("Moved in: %d saved hosts, %d database passwords.", r.Peers, r.PGPasswords),
		"SSH key: " + key + ".",
		fmt.Sprintf("Old .v512 keys: %d set(s), only to open old files.", r.LegacyEpochs),
		fmt.Sprintf("Log lines sealed: %d security, %d reports.", r.LogLines, r.ReportLines),
	}
	if r.TOTPDeleted {
		lines = append(lines, "Old TOTP secret deleted.")
	}
	lines = append(lines,
		"! Remove SSH-Vault from your authenticator app.",
		"! Old files are kept, unencrypted, in:",
		"  "+r.BackupConfig,
		"! Delete that folder once this version works for you.")
	if msg.err != nil {
		lines = append(lines, "! "+msg.err.Error())
	}
	a.report = lines
	a.mode = authMigrated
	a.who = e.S.Username + "@" + e.S.Device
	a.theme = e.Theme()
	return m, nil
}

// enterMain opens the dashboard after Door 1.
func (m *Model) enterMain(status string) (tea.Model, tea.Cmd) {
	m.scr = scrMain
	m.auth = authState{}
	m.lastKey = time.Now()
	m.status = statusLine{style: m.env.Theme().Alt, text: status}
	return m, m.gather()
}

func itoa(n int) string { return strconv.Itoa(n) }

func (m *Model) mainKey(name string) (tea.Model, tea.Cmd) {
	e := m.env
	s := m.mainSel
	switch name {
	case "LEFT", "h", "H":
		if s%2 == 1 {
			m.mainSel = s - 1
		} else {
			m.mainSel = s + 1
		}
	case "RIGHT", "l", "L":
		if s%2 == 0 {
			m.mainSel = s + 1
		} else {
			m.mainSel = s - 1
		}
	case "UP":
		m.mainSel = (s - 2 + 4) % 4
	case "DOWN", "j", "J":
		m.mainSel = (s + 2) % 4
	case "c", "C":
		return m, m.wizard(m.connectHost)
	case "p", "P":
		return m, m.wizard(m.pushKey)
	case "k", "K":
		return m, m.wizard(m.v512Files)
	case "d", "D":
		return m.openSession()
	case "1", "2", "3", "4":
		m.mainSel = int(name[0] - '1')
		return m.openDesk(m.mainSel)
	case "?":
		return m, m.wizard(func(c *Console) { showHelp(c, "main", m.env.P.Downloads) })
	case "ENTER":
		return m.openDesk(m.mainSel)
	case "q", "Q", "ESC", "QUIT":
		e.Security("AUTH", "Vault locked and exited by "+e.S.Username)
		e.Lock()
		return m, tea.Quit
	}
	return m, nil
}

func (m *Model) openDesk(i int) (tea.Model, tea.Cmd) {
	m.scr = []screen{scrData, scrRemote, scrSecurity, scrSettings}[i]
	return m, m.gather()
}

func (m *Model) deskKey(name string, sel *int, n int, help string, action func(int) tea.Cmd) (tea.Model, tea.Cmd) {
	switch name {
	case "UP", "k", "K":
		*sel = (*sel - 1 + n) % n
	case "DOWN", "j", "J":
		*sel = (*sel + 1) % n
	case "b", "B", "ESC", "q", "Q", "QUIT":
		m.scr = scrMain
		return m, m.gather()
	case "?":
		return m, m.wizard(func(c *Console) { showHelp(c, help, m.env.P.Downloads) })
	case "ENTER":
		return m, action(*sel)
	}
	return m, nil
}

// --- traffic gauge ---

func (m *Model) startTraffic() tea.Cmd {
	m.traffic = trafficState{prev: map[string][2]uint64{}}
	if devs, err := telemetry.NetDev(); err == nil {
		for _, d := range devs {
			m.traffic.prev[d.Name] = [2]uint64{d.RX, d.TX}
		}
	}
	m.scr = scrTraffic
	return trafficTick()
}

func (m *Model) sampleTraffic() {
	devs, err := telemetry.NetDev()
	if err != nil {
		return
	}
	rows := make([]trafficRow, 0, len(devs))
	for _, d := range devs {
		p, ok := m.traffic.prev[d.Name]
		if !ok {
			p = [2]uint64{d.RX, d.TX}
		}
		drx := (int64(d.RX) - int64(p[0])) / 1024
		dtx := (int64(d.TX) - int64(p[1])) / 1024
		if drx < 0 {
			drx = 0
		}
		if dtx < 0 {
			dtx = 0
		}
		m.traffic.prev[d.Name] = [2]uint64{d.RX, d.TX}
		rows = append(rows, trafficRow{name: d.Name, rxKB: drx, txKB: dtx, totalMB: int64((d.RX + d.TX) / 1048576)})
	}
	m.traffic.rows = rows
}

// --- view ---

// Frame draws the current screen on a canvas of the given size (at least
// 64x22, as the bash get_term_size).
func (m *Model) Frame(cols, lines int) *canvas.Canvas {
	if cols < minCols {
		cols = minCols
	}
	if lines < minLines {
		lines = minLines
	}
	c := canvas.New(lines, cols)
	switch m.scr {
	case scrAuth:
		m.renderAuth(c)
	case scrMain:
		m.renderMain(c)
	case scrData:
		m.renderData(c)
	case scrRemote:
		m.renderRemote(c)
	case scrSecurity:
		m.renderSecurity(c)
	case scrSettings:
		m.renderSettings(c)
	case scrTraffic:
		m.renderTraffic(c)
	case scrSession:
		m.renderSession(c)
	}
	if m.scr != scrAuth {
		m.drawControlBar(c)
		m.drawQuestion(c)
	}
	return c
}

// View implements tea.Model. A terminal smaller than 64x22 shows the top
// left of the full layout, as the bash version did.
func (m *Model) View() string {
	c := m.Frame(m.w, m.h)
	return c.RenderCrop(m.h, m.w)
}
