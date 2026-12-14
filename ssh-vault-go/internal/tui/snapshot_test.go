package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
)

var update = flag.Bool("update", false, "rewrite the golden screen files")

// fixedModel is an unlocked dashboard with settings pinned, so the
// screens come out the same on every machine.
func fixedModel(t *testing.T) *Model {
	t.Helper()
	env := newTestEnv(t)
	if err := env.Create([]byte("test passphrase")); err != nil {
		t.Fatal(err)
	}
	env.S.Username, env.S.Device = "matt", "pixel"
	env.S.Theme, env.S.FontStyle = "orangeos", "nerd"
	env.S.PGUser, env.S.PGName = "postgres", "orangevault"
	env.S.RequireApproval, env.S.IdleLockMinutes = false, 15
	// The SSH key and the log carry random data and times; leave them out.
	env.V.Data.SSHPub = ""
	env.Profile.SSHFP = ""
	_ = os.Truncate(env.P.SecurityLog, 0)
	m, err := New(env)
	if err != nil {
		t.Fatal(err)
	}
	m.scr = scrMain
	m.auth = authState{}
	m.stKnown = true
	m.st = core.Status{PG: "UNCONFIGURED"}
	return m
}

func newTestEnv(t *testing.T) *core.Env {
	t.Helper()
	dir := t.TempDir()
	p := paths.New(filepath.Join(dir, "config"), filepath.Join(dir, "data"))
	env, err := core.New(p, false)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func door1(m *Model, mode authMode) {
	m.scr = scrAuth
	m.auth = authState{mode: mode, who: "matt@pixel", theme: m.env.Theme()}
}

func TestScreens(t *testing.T) {
	screens := []struct {
		name string
		set  func(m *Model)
	}{
		{"auth", func(m *Model) { door1(m, authUnlock); m.auth.input = "secret" }},
		{"auth-create", func(m *Model) { door1(m, authCreate) }},
		{"auth-migrate", func(m *Model) { door1(m, authMigrateAsk) }},
		{"auth-locked", func(m *Model) {
			door1(m, authUnlock)
			m.auth.locked = true
			m.auth.waitUntil = time.Now().Add(14*time.Minute + 30*time.Second + 500*time.Millisecond)
		}},
		{"main", func(m *Model) { m.scr = scrMain }},
		{"main-sel3", func(m *Model) { m.scr = scrMain; m.mainSel = 3; m.status = statusLine{} }},
		{"data", func(m *Model) { m.scr = scrData }},
		{"remote", func(m *Model) { m.scr = scrRemote; m.remoteSel = 2 }},
		{"security", func(m *Model) { m.scr = scrSecurity; m.secSel = 6 }},
		{"settings", func(m *Model) { m.scr = scrSettings; m.setSel = 1 }},
		{"session", func(m *Model) { m.scr = scrSession }},
		{"settings-doors", func(m *Model) { m.scr = scrSettings; m.setSel = 9 }},
		{"traffic", func(m *Model) {
			m.scr = scrTraffic
			m.traffic.rows = []trafficRow{{name: "wlan0", rxKB: 12, txKB: 3, totalMB: 841}, {name: "lo", totalMB: 2}}
		}},
	}
	for _, size := range [][2]int{{64, 22}, {84, 26}} {
		for _, s := range screens {
			name := fmt.Sprintf("%s-%dx%d", s.name, size[0], size[1])
			t.Run(name, func(t *testing.T) {
				m := fixedModel(t)
				s.set(m)
				got := m.Frame(size[0], size[1]).Plain()
				golden := filepath.Join("testdata", name+".txt")
				if *update {
					if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(golden)
				if err != nil {
					t.Fatalf("missing golden file (run go test ./internal/tui -update): %v", err)
				}
				if got != string(want) {
					t.Errorf("screen %s changed:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
				}
			})
		}
	}
}

// Every frame must fill exactly the terminal it was drawn for, and no row
// may be wider than the terminal.
func TestFrameFitsTerminal(t *testing.T) {
	m := fixedModel(t)
	for _, scr := range []screen{scrAuth, scrMain, scrData, scrRemote, scrSecurity, scrSettings, scrTraffic, scrSession} {
		m.scr = scr
		for _, size := range [][2]int{{64, 22}, {84, 26}, {120, 40}, {40, 12}} {
			out := m.Frame(size[0], size[1]).RenderCrop(size[1], size[0])
			if n := strings.Count(out, "\n") + 1; n > max(size[1], minLines) {
				t.Errorf("screen %d at %v: %d rows", scr, size, n)
			}
		}
	}
}

// Several runes in one key message (fast typing) act like separate keys.
func TestBurstKeys(t *testing.T) {
	m := fixedModel(t)
	m.scr = scrData
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("jjj")})
	if m.dataSel != 3 {
		t.Fatalf("dataSel = %d, want 3", m.dataSel)
	}
}

func TestBurstBackThenDesk(t *testing.T) {
	m := fixedModel(t)
	m.scr = scrSettings
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("b3")})
	if m.scr != scrSecurity {
		t.Fatalf("screen = %d, want security", m.scr)
	}
}
