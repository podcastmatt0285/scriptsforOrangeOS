package seclog

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealedLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security.sealed.log")
	key := bytes.Repeat([]byte{7}, 32)
	l := Open(path, append([]byte{}, key...))
	l.Add("BAN", "Banned 203.0.113.9 via list")
	l.Add("AUTH", "evil \x1b[2Jescape")
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "203.0.113.9") {
		t.Fatal("log readable without the key")
	}
	tail := Open(path, append([]byte{}, key...)).Tail(5)
	if len(tail) != 2 || !strings.Contains(tail[0], "[BAN] Banned 203.0.113.9") || strings.Contains(tail[1], "\x1b") {
		t.Fatalf("tail = %q", tail)
	}
	if got := Open(path, bytes.Repeat([]byte{8}, 32)).Tail(5); len(got) != 0 {
		t.Fatalf("other key read %q", got)
	}
	plain := filepath.Join(dir, "security.log")
	_ = os.WriteFile(plain, []byte("[2026-01-01 00:00:00] [AUTH] old line\n\n"), 0o600)
	if n, err := l.ImportPlain(plain); err != nil || n != 1 {
		t.Fatalf("import %d %v", n, err)
	}
	l.Close()
	var nilLog *Log
	nilLog.Add("X", "no panic")
}

func TestBlocklist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blocked")
	if !ValidIP("10.0.0.0/8") || ValidIP("1.2.3") || ValidIP("") || ValidIP("1.2.3.4; rm") {
		t.Fatal("ValidIP")
	}
	_ = LocalBlock(path, "10.0.0.0/8")
	_ = LocalBlock(path, "10.0.0.0/8")
	if len(Blocklist(path)) != 1 || !IsBlocked(path, "10.1.2.3") || IsBlocked(path, "192.168.1.1") {
		t.Fatal("blocklist")
	}
}
