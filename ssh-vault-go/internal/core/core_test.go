package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

var pass = []byte("correct horse battery")

func newEnv(t *testing.T) *Env {
	t.Helper()
	root := t.TempDir()
	e, err := New(paths.New(filepath.Join(root, "cfg", "ssh-vault"), filepath.Join(root, "data", "ssh-vault")), false)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func unlock(t *testing.T, e *Env, pw []byte) UnlockResult {
	t.Helper()
	v, err := CheckPassphrase(e.P.Vault, pw)
	return e.FinishUnlock(v, err, time.Now())
}

func TestCreateLockUnlock(t *testing.T) {
	e := newEnv(t)
	if e.HasVault() || e.Unlocked() {
		t.Fatal("fresh env has a vault")
	}
	if err := e.Create(pass); err != nil {
		t.Fatal(err)
	}
	pub := e.PubKey()
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("no ssh key: %q", pub)
	}
	if b, err := os.ReadFile(e.P.RunSSHKey); err != nil || !strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("run key not written")
	}
	e.S.Bio = "secret bio"
	e.S.IdleLockMinutes = 5
	if err := e.SaveSettings(); err != nil {
		t.Fatal(err)
	}
	if err := e.SetPGPassword("127.0.0.1", "*", "db", "u", "pgpw"); err != nil {
		t.Fatal(err)
	}
	e.Security("TEST", "hello sealed log")
	e.Lock()
	if e.Unlocked() || e.PubKey() != "" || e.Log != nil {
		t.Fatal("still unlocked")
	}
	if _, err := os.Stat(e.P.RunSSHKey); err == nil {
		t.Fatal("run key left after lock")
	}
	if e.SSHFingerprint() != sshx.Fingerprint(pub) {
		t.Fatal("locked fingerprint not from profile")
	}
	raw, _ := os.ReadFile(e.P.SecurityLog)
	if strings.Contains(string(raw), "hello") {
		t.Fatal("log not sealed")
	}

	if r := unlock(t, e, []byte("wrong passphrase!")); !errors.Is(r.Err, vault.ErrWrongPassphrase) || r.Wait != time.Second {
		t.Fatalf("wrong pass: %+v", r)
	}
	r := unlock(t, e, pass)
	if r.Err != nil || r.FailsBefore != 1 {
		t.Fatalf("unlock: %+v", r)
	}
	if e.S.Bio != "secret bio" || e.S.IdleLockMinutes != 5 || e.PubKey() != pub {
		t.Fatal("settings not restored")
	}
	if e.V.Data.PGPassword("127.0.0.1", "5432", "db", "u") != "pgpw" {
		t.Fatal("pg password lost")
	}
	tail := strings.Join(e.Log.Tail(10), "\n")
	if !strings.Contains(tail, "hello sealed log") || !strings.Contains(tail, "1 wrong passphrase") {
		t.Fatalf("log tail: %s", tail)
	}

	if err := e.ChangePassphrase(pass, []byte("a brand new passphrase")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(e.Log.Tail(10), "\n"), "hello sealed log") {
		t.Fatal("log lost after passphrase change")
	}
	e.Lock()
	if r := unlock(t, e, []byte("a brand new passphrase")); r.Err != nil {
		t.Fatal(r.Err)
	}
	if !strings.Contains(strings.Join(e.Log.Tail(10), "\n"), "passphrase changed") {
		t.Fatal("log unreadable after change")
	}
}

func TestLockoutAfterFive(t *testing.T) {
	e := newEnv(t)
	if err := e.Create(pass); err != nil {
		t.Fatal(err)
	}
	e.Lock()
	var r UnlockResult
	for i := 0; i < 5; i++ {
		r = unlock(t, e, []byte("nope nope nope"))
	}
	if !r.Locked || r.Wait < 14*time.Minute {
		t.Fatalf("not locked after 5: %+v", r)
	}
	if locked, _ := e.Lockout().Locked(time.Now()); !locked {
		t.Fatal("lock not saved")
	}
}

func writeBash(t *testing.T, p paths.Paths) (master string) {
	t.Helper()
	os.MkdirAll(filepath.Join(p.LegacyKeyDir, "archive", "epoch_1"), 0o700)
	os.MkdirAll(p.DataDir, 0o700)
	w := func(f, s string) {
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w(p.LegacyProfile, "APP_USERNAME=\"matt\"\nAPP_DEVICE=\"pixel\"\nAPP_THEME=\"matrix\"\nAPP_2FA_ENABLED=\"true\"\nPG_DB_USER=\"pg\"\nPG_DB_NAME=\"vaultdb\"\n")
	w(p.LegacyHostConf, "PG_URL=\"postgresql://pg@127.0.0.1:5432/vaultdb\"\n")
	w(p.LegacyPeers, "home|10.0.0.2|22|5432|15432|pg|vaultdb\n\n10.0.0.9:2222|15433\n")
	w(p.LegacyPgpass, "127.0.0.1:15432:vaultdb:pg:pa\\:ss\n")
	w(p.LegacyTOTP, "JBSWY3DPEHPK3PXP\n")
	w(p.LegacySecLog, "[2026-01-01 00:00:00] [AUTH] old line\n")
	master = strings.Repeat("c3", 64)
	old := strings.Repeat("d4", 64)
	k2, k1 := v512.DeriveEpoch(master, 2), v512.DeriveEpoch(old, 1)
	w(filepath.Join(p.LegacyKeyDir, "epoch"), "2\n")
	w(filepath.Join(p.LegacyKeyDir, "master_512.key"), master+"\n")
	w(filepath.Join(p.LegacyKeyDir, "layer_a_512.key"), k2.A+"\n")
	w(filepath.Join(p.LegacyKeyDir, "layer_b_512.key"), k2.B+"\n")
	a := filepath.Join(p.LegacyKeyDir, "archive", "epoch_1")
	w(filepath.Join(a, "master_512.key"), old+"\n")
	w(filepath.Join(a, "layer_a_512.key"), k1.A+"\n")
	w(filepath.Join(a, "layer_b_512.key"), k1.B+"\n")
	priv, pub, err := sshx.GenerateKey("matt@pixel")
	if err != nil {
		t.Fatal(err)
	}
	w(filepath.Join(p.LegacyKeyDir, "id_ed25519"), priv)
	w(filepath.Join(p.LegacyKeyDir, "id_ed25519.pub"), pub+"\n")
	return master
}

func TestMigrate(t *testing.T) {
	e := newEnv(t)
	master := writeBash(t, e.P)
	if !e.CanMigrate() {
		t.Fatal("legacy files not seen")
	}
	// An old .v512 file sealed with epoch 1 keys.
	in := filepath.Join(t.TempDir(), "note.txt")
	os.WriteFile(in, []byte("old secret"), 0o600)
	k1 := v512.DeriveEpoch(strings.Repeat("d4", 64), 1)
	if err := v512.SealLegacy(in, in+".v512", "1", k1); err != nil {
		t.Fatal(err)
	}
	oldPub, _ := os.ReadFile(filepath.Join(e.P.LegacyKeyDir, "id_ed25519.pub"))

	r, err := e.Migrate(pass, MigrateOptions{DeleteTOTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.Peers != 2 || r.PGPasswords != 1 || r.LegacyEpochs != 2 || !r.SSHKey || r.LogLines != 1 || !r.TOTPDeleted {
		t.Fatalf("report: %+v", r)
	}
	if e.S.Username != "matt" || e.S.Theme != "matrix" || e.S.PGURL == "" || e.S.IdleLockMinutes != 15 {
		t.Fatalf("settings: %+v", e.S)
	}
	if e.PubKey() != strings.TrimSpace(string(oldPub)) {
		t.Fatal("ssh key not carried over")
	}
	if got := e.Peers()[1]; got.Target != "10.0.0.9" || got.SSHPort != "2222" || got.LocalPort != "15433" {
		t.Fatalf("legacy peer: %+v", got)
	}
	if e.V.Data.PGPassword("127.0.0.1", "15432", "vaultdb", "pg") != "pa:ss" {
		t.Fatal("pgpass not imported")
	}
	out := filepath.Join(t.TempDir(), "o")
	if err := v512.OpenAny(in+".v512", out, nil, e.LegacyKeys()); err != nil {
		t.Fatal(err)
	}
	if e.CanMigrate() || e.P.LegacyExists() {
		t.Fatal("old files still in place")
	}
	if _, err := os.Stat(filepath.Join(e.P.BackupConfigDir, "keys", "master_512.key")); err != nil {
		t.Fatal("keys not in backup")
	}
	if _, err := os.Stat(filepath.Join(e.P.BackupConfigDir, "totp.secret")); err == nil {
		t.Fatal("totp kept though deletion was asked")
	}
	if !strings.Contains(strings.Join(e.Log.Tail(10), "\n"), "old line") {
		t.Fatal("old log not imported")
	}
	vraw, _ := os.ReadFile(e.P.Vault)
	if strings.Contains(string(vraw), master[:32]) || strings.Contains(string(vraw), "matt") {
		t.Fatal("vault leaks plaintext")
	}
	e.Lock()
	if r := unlock(t, e, pass); r.Err != nil {
		t.Fatal(r.Err)
	}
	if e.HasLegacyKeys() != true || len(e.Peers()) != 2 {
		t.Fatal("migrated vault does not reopen")
	}
}
