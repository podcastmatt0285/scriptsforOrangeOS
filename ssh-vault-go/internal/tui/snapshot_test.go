package tui

import (
	tea "github.com/charmbracelet/bubbletea"

	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/core"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
)

var update = flag.Bool("update", false, "rewrite the golden screen files")

// fixedModel is a dashboard with settings and keys pinned, so the screens
// come out the same on every machine.
func fixedModel(t *testing.T) *Model {
	t.Helper()
	dir := t.TempDir()
	p := paths.New(filepath.Join(dir, "config"), filepath.Join(dir, "data"))
	env, err := core.New(p, false)
	if err != nil {
		t.Fatal(err)
	}
	env.S.Username, env.S.Device = "matt", "pixel"
	env.S.Theme, env.S.FontStyle = "orangeos", "nerd"
	env.S.PGUser, env.S.PGName = "postgres", "orangevault"
	env.S.TwoFA, env.S.RequireApproval = true, false
	master := strings.Repeat("ab", 64)
	b, err := v512.ParseBundle("VAULT512_BUNDLE|3|" + master + "|" + v512.SHA512Hex("3|" + master)[:16])
	if err != nil {
		t.Fatal(err)
	}
	if err := env.Keys.ImportBundle(b); err != nil {
		t.Fatal(err)
	}
	// A pinned TOTP secret so New takes the code path.
	if err := os.WriteFile(p.TOTPSecret, []byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := New(env)
	if err != nil {
		t.Fatal(err)
	}
	m.stKnown = true
	m.st = core.Status{PG: "UNCONFIGURED"}
	return m
}

func TestScreens(t *testing.T) {
	screens := []struct {
		name string
		set  func(m *Model)
	}{
		{"auth", func(m *Model) { m.scr = scrAuth }},
		{"main", func(m *Model) { m.scr = scrMain }},
		{"main-sel3", func(m *Model) { m.scr = scrMain; m.mainSel = 3; m.status = statusLine{} }},
		{"data", func(m *Model) { m.scr = scrData }},
		{"remote", func(m *Model) { m.scr = scrRemote; m.remoteSel = 2 }},
		{"security", func(m *Model) { m.scr = scrSecurity; m.secSel = 6 }},
		{"settings", func(m *Model) { m.scr = scrSettings; m.setSel = 1 }},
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
	for _, scr := range []screen{scrAuth, scrMain, scrData, scrRemote, scrSecurity, scrSettings, scrTraffic} {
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
