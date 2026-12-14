package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
)

// send delivers a key and runs any command it returns once, feeding the
// resulting message back, the way the program loop would for a quick
// background job.
func send(m *Model, k tea.KeyMsg) {
	_, cmd := m.Update(k)
	drain(m, cmd)
}

func drain(m *Model, cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case unlockDoneMsg, setupDoneMsg:
		_, next := m.Update(msg)
		_ = next // status checks and ticks are not needed here
	}
}

func typeLine(m *Model, s string) {
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
	send(m, tea.KeyMsg{Type: tea.KeyEnter})
}

func TestDoor1CreateAndUnlock(t *testing.T) {
	env := newTestEnv(t)
	m, _ := New(env)
	if m.auth.mode != authCreate {
		t.Fatalf("mode = %d, want create", m.auth.mode)
	}
	typeLine(m, "short")
	if m.auth.step != 0 || !strings.Contains(m.auth.msg, "Too short") {
		t.Fatalf("short passphrase accepted: %+v", m.auth)
	}
	typeLine(m, "long enough one")
	typeLine(m, "long enough two")
	if m.auth.step != 0 || !strings.Contains(m.auth.msg, "didn't match") {
		t.Fatal("mismatch accepted")
	}
	typeLine(m, "long enough one")
	typeLine(m, "long enough one")
	if m.scr != scrMain || !env.Unlocked() || !env.HasVault() {
		t.Fatalf("not on the dashboard: scr=%d msg=%q", m.scr, m.auth.msg)
	}
	// Plain text never shows on screen while typing.
	m.lock("test")
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("long enough")})
	if strings.Contains(m.Frame(84, 26).Plain(), "long") {
		t.Fatal("passphrase echoed")
	}
	send(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.scr != scrAuth || !m.auth.waiting() {
		t.Fatal("wrong passphrase not refused")
	}
	// Input is ignored during the back-off.
	m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("x")})
	if m.auth.input != "" {
		t.Fatal("typed during back-off")
	}
	m.auth.waitUntil = time.Time{}
	typeLine(m, "long enough one")
	if m.scr != scrMain || !strings.Contains(m.status.text, "1 wrong") {
		t.Fatalf("unlock: scr=%d status=%q", m.scr, m.status.text)
	}
}

func TestIdleLockAndQuit(t *testing.T) {
	m := fixedModel(t)
	m.lastKey = time.Now().Add(-16 * time.Minute)
	m.Update(tickMsg{})
	if m.scr != scrAuth || m.env.Unlocked() || m.auth.mode != authUnlock {
		t.Fatal("did not lock after 15 idle minutes")
	}
	if _, err := os.Stat(m.env.P.RunSSHKey); err == nil {
		t.Fatal("ssh key left in run folder")
	}

	m = fixedModel(t)
	m.env.S.IdleLockMinutes = -1
	m.lastKey = time.Now().Add(-48 * time.Hour)
	m.Update(tickMsg{})
	if m.scr == scrAuth {
		t.Fatal("locked although idle lock is never")
	}
	m.inConsole = true
	m.env.S.IdleLockMinutes = 1
	m.Update(tickMsg{})
	if m.scr == scrAuth {
		t.Fatal("locked while a wizard had the terminal")
	}
	m.inConsole = false
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("q")})
	if cmd == nil || m.env.Unlocked() {
		t.Fatal("q did not lock and quit")
	}
}

func TestDoor1Migrate(t *testing.T) {
	env := newTestEnv(t)
	p := env.P
	os.MkdirAll(p.ConfigDir, 0o700)
	os.WriteFile(p.LegacyProfile, []byte("APP_USERNAME=\"matt\"\nAPP_DEVICE=\"pixel\"\n"), 0o600)
	os.WriteFile(p.LegacyTOTP, []byte("JBSWY3DPEHPK3PXP\n"), 0o600)
	m, _ := New(env)
	if m.auth.mode != authMigrateAsk {
		t.Fatalf("mode = %d", m.auth.mode)
	}
	send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("m")})
	if m.auth.mode != authTOTPAsk {
		t.Fatal("TOTP question skipped")
	}
	send(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune("y")})
	typeLine(m, "migrated passphrase")
	typeLine(m, "migrated passphrase")
	if m.auth.mode != authMigrated {
		t.Fatalf("mode = %d msg = %q", m.auth.mode, m.auth.msg)
	}
	screen := m.Frame(84, 26).Plain()
	if !strings.Contains(screen, "authenticator") || !strings.Contains(screen, "bash-backup") {
		t.Fatalf("migration screen:\n%s", screen)
	}
	if _, err := os.Stat(filepath.Join(p.BackupConfigDir, "totp.secret")); err == nil {
		t.Fatal("TOTP secret kept")
	}
	send(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.scr != scrMain || m.env.S.Username != "matt" {
		t.Fatal("migrated dashboard not shown")
	}
}

func TestDryRunNoVault(t *testing.T) {
	env := newTestEnv(t)
	env.DryRun = true
	m, _ := New(env)
	if m.auth.mode != authNoVaultDry {
		t.Fatalf("mode = %d", m.auth.mode)
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if cmd == nil {
		t.Fatal("Esc did not quit")
	}
}
