// Package tui is the ssh-vault dashboard: the auth gate, the main
// dashboard and the four desks, drawn exactly like the bash version, with
// the plain-terminal wizards it ran between screens.
package tui

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/canvas"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/totp"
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
)

type authMode int

const (
	authCode authMode = iota
	authProvision
	authKeyOnly
)

type authState struct {
	mode     authMode
	secret   string
	engineOK bool
	input    string
	attempts int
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

	// consoleQueued is set when a key hands the terminal to a wizard.
	consoleQueued bool

	// ExitCode is what main should exit with (1 after three wrong codes).
	ExitCode int
	// FailMessage is printed by main after the TUI closes.
	FailMessage string
}

// New prepares the auth gate. The keys must already exist (EnsureKeys).
func New(env *core.Env) (*Model, error) {
	m := &Model{env: env, scr: scrAuth, w: 84, h: 26}
	t := env.Theme()
	m.status = statusLine{style: t.Alt, text: "✦ Unlocked. New? Press p, then c. ? = help."}

	if _, err := os.Stat(env.P.TOTPSecret); err != nil {
		secret, err := totp.NewSecret()
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(env.P.TOTPSecret, []byte(secret+"\n"), 0o600); err != nil {
			return nil, err
		}
		_ = os.Chmod(env.P.TOTPSecret, 0o600)
		m.auth = authState{mode: authProvision, secret: secret}
		return m, nil
	}
	if !env.S.TwoFA || env.DryRun {
		m.auth = authState{mode: authKeyOnly}
		return m, nil
	}
	b, _ := os.ReadFile(env.P.TOTPSecret)
	secret := strings.TrimSpace(string(b))
	m.auth = authState{mode: authCode, secret: secret, engineOK: totp.Usable(secret)}
	return m, nil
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
func (m *Model) Init() tea.Cmd { return tea.Batch(m.gather(), tick()) }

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
		return m, tea.Batch(m.gather(), tick())
	case consoleDoneMsg:
		return m, m.gather()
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
		if msg.Type == tea.KeyRunes && len(msg.Runes) > 1 && !msg.Paste {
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
	if m.scr == scrAuth {
		return m.authKey(name, k)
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
			_ = m.env.SaveProfile()
		}
		return m.deskKey(name, &m.setSel, len(settingsDesk.items), "settings", m.settingsAction)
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
	if name == "QUIT" {
		m.ExitCode = 130
		return m, tea.Quit
	}
	a := &m.auth
	switch a.mode {
	case authProvision:
		if name == "ENTER" {
			e.Security("AUTH", "Initial vault provisioning completed for "+e.S.Username+"@"+e.S.Device)
			m.scr = scrMain
		}
	case authKeyOnly:
		if name == "ENTER" {
			e.Security("AUTH", "Vault unlocked (key-only mode) by "+e.S.Username)
			m.scr = scrMain
		}
	default:
		switch name {
		case "ENTER":
			code := strings.TrimSpace(a.input)
			a.input = ""
			if !totp.Usable(a.secret) || totp.Verify(a.secret, code, time.Now()) {
				e.Security("AUTH", "Successful 2FA unlock by "+e.S.Username+"@"+e.S.Device)
				m.scr = scrMain
				return m, nil
			}
			a.attempts++
			e.Security("WARN", "Failed TOTP auth attempt ("+itoa(a.attempts)+"/3) by "+e.S.Username)
			if a.attempts >= 3 {
				m.ExitCode = 1
				m.FailMessage = theme.Err + "✗ Too many failed authentication attempts. Incident logged." + theme.Reset
				return m, tea.Quit
			}
		case "BACKSPACE":
			if r := []rune(a.input); len(r) > 0 {
				a.input = string(r[:len(r)-1])
			}
		default:
			if k.Type == tea.KeyRunes || k.Type == tea.KeySpace {
				if len([]rune(a.input)) < 64 {
					a.input += string(k.Runes)
					if k.Type == tea.KeySpace {
						a.input += " "
					}
				}
			}
		}
	}
	return m, nil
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
		return m, m.wizard(m.vaultPairing)
	case "1", "2", "3", "4":
		m.mainSel = int(name[0] - '1')
		return m.openDesk(m.mainSel)
	case "?":
		return m, m.wizard(func(c *Console) { showHelp(c, "main", m.env.P.Downloads) })
	case "ENTER":
		return m.openDesk(m.mainSel)
	case "q", "Q", "ESC", "QUIT":
		e.Security("AUTH", "Vault locked and exited by "+e.S.Username)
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
	}
	return c
}

// View implements tea.Model. A terminal smaller than 64x22 shows the top
// left of the full layout, as the bash version did.
func (m *Model) View() string {
	c := m.Frame(m.w, m.h)
	return c.RenderCrop(m.h, m.w)
}
