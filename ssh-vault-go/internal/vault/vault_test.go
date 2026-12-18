package vault

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
)

func TestCreateOpenChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.v1")
	d := Data{Settings: config.Defaults(), SSHKey: "secret-key", PGPasswords: map[string]string{"127.0.0.1:*:db:u": "pw"}}
	d.Peers = []config.Peer{{Label: "nas", Target: "m@10.0.0.2", SSHPort: "22"}}
	if _, err := Create(path, []byte("short"), d); err == nil {
		t.Fatal("short passphrase accepted")
	}
	v, err := Create(path, []byte("correct horse battery"), d)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	for _, needle := range []string{"secret-key", "nas", "10.0.0.2", "pw"} {
		if containsBytes(raw, needle) {
			t.Errorf("vault file shows %q in the clear", needle)
		}
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	if _, err := Open(path, []byte("wrong passphrase!")); err != ErrWrongPassphrase {
		t.Fatalf("wrong passphrase: %v", err)
	}
	w, err := Open(path, []byte("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	if w.Data.SSHKey != "secret-key" || len(w.Data.Peers) != 1 || w.Data.PGPassword("127.0.0.1", "15432", "db", "u") != "pw" {
		t.Fatalf("data lost: %+v", w.Data)
	}
	if err := v.ChangePassphrase([]byte("nope nope nope"), []byte("another long one")); err != ErrWrongPassphrase {
		t.Fatalf("change with wrong old: %v", err)
	}
	if err := v.ChangePassphrase([]byte("correct horse battery"), []byte("another long one")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, []byte("correct horse battery")); err != ErrWrongPassphrase {
		t.Fatal("old passphrase still opens")
	}
	if _, err := Open(path, []byte("another long one")); err != nil {
		t.Fatal(err)
	}
	v.Lock()
	if v.Unlocked() || v.Save() == nil {
		t.Fatal("locked vault still saves")
	}
}

func TestTamperDetected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.v1")
	if _, err := Create(path, []byte("correct horse battery"), Data{Settings: config.Defaults()}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	raw[len(raw)-5] ^= 1
	_ = os.WriteFile(path, raw, 0o600)
	if _, err := Open(path, []byte("correct horse battery")); err == nil {
		t.Fatal("tampered vault opened")
	}
}

func TestRejectsExcessiveMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oom.v1")
	if _, err := Create(path, []byte("correct horse battery"), Data{Settings: config.Defaults()}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	// Memory field is at len(magic)+4 .. len(magic)+8; set it above MaxMemory.
	binary.BigEndian.PutUint32(raw[len(magic)+4:len(magic)+8], MaxMemory+1024)
	_ = os.WriteFile(path, raw, 0o600)
	if _, err := Open(path, []byte("correct horse battery")); err == nil {
		t.Fatal("vault with excessive Argon2id memory was accepted")
	}
}

func TestLockout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lockout.json")
	now := time.Unix(1_800_000_000, 0)
	l := LoadLockout(path)
	if l.Delay() != 0 {
		t.Fatal("delay before any failure")
	}
	for i := 1; i <= 4; i++ {
		l.Fail(now)
		if got, want := l.Delay(), time.Second<<uint(i-1); got != want {
			t.Errorf("after %d fails delay %v, want %v", i, got, want)
		}
		if locked, _ := l.Locked(now); locked {
			t.Fatalf("locked after %d", i)
		}
	}
	l.Fail(now)
	_ = l.Save(path)
	l = LoadLockout(path) // survives a restart
	if locked, until := l.Locked(now); !locked || !until.Equal(now.Add(LockDuration)) {
		t.Fatalf("not locked after 5: %v %v", locked, until)
	}
	if locked, _ := l.Locked(now.Add(LockDuration + time.Second)); locked {
		t.Fatal("still locked after 15 minutes")
	}
	if n := l.Succeed(); n != 5 {
		t.Fatalf("Succeed reported %d", n)
	}
}

func containsBytes(b []byte, s string) bool {
	for i := 0; i+len(s) <= len(b); i++ {
		if string(b[i:i+len(s)]) == s {
			return true
		}
	}
	return false
}
