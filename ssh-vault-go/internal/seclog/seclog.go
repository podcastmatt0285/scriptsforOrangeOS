// Package seclog is the security log, the incident reports and the IP
// blocklist. Log lines are sealed one by one with a key from the vault, so
// someone with the device's files can't read them without the passphrase.
package seclog

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// AuditFunc forwards a log entry to the host's Postgres audit_log, when one
// is connected. It may be nil.
type AuditFunc func(actor, event, detail string)

// Log is an append-only sealed log file.
type Log struct {
	mu     sync.Mutex
	path   string
	key    []byte
	Actor  func() string
	Audit  AuditFunc
	DryRun bool
}

// Open returns a log writer/reader for path sealed with key (32 bytes).
func Open(path string, key []byte) *Log {
	return &Log{path: path, key: key}
}

// Close wipes the key.
func (l *Log) Close() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.key {
		l.key[i] = 0
	}
	l.key = nil
}

func (l *Log) seal(line string) (string, error) {
	if l.key == nil {
		return "", errors.New("log is locked")
	}
	aead, err := chacha20poly1305.NewX(l.key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, []byte(line), []byte("ssh-vault-log-v1"))
	return "v1:" + base64.StdEncoding.EncodeToString(ct), nil
}

func (l *Log) open(enc string) (string, bool) {
	if !strings.HasPrefix(enc, "v1:") || l.key == nil {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(enc[3:])
	if err != nil {
		return "", false
	}
	aead, err := chacha20poly1305.NewX(l.key)
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", false
	}
	pt, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte("ssh-vault-log-v1"))
	if err != nil {
		return "", false
	}
	return string(pt), true
}

// Sanitize removes control characters so log text can't carry terminal
// escapes onto the screen.
func Sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Add appends "[time] [LEVEL] message" like the bash log_security.
func (l *Log) Add(level, msg string) {
	if l == nil {
		return
	}
	line := fmt.Sprintf("[%s] [%s] %s", time.Now().Format("2006-01-02 15:04:05"), Sanitize(level), Sanitize(msg))
	l.AppendRaw(line)
	if l.Audit != nil && !l.DryRun {
		actor := ""
		if l.Actor != nil {
			actor = l.Actor()
		}
		l.Audit(actor, "SEC_"+level, msg)
	}
}

// AppendRaw seals and appends one line as it is.
func (l *Log) AppendRaw(line string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	enc, err := l.seal(line)
	if err != nil {
		return
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(enc + "\n")
}

// Tail returns the last n readable lines (every line when n < 0).
func (l *Log) Tail(n int) []string {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Open(l.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var ring []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if pt, ok := l.open(sc.Text()); ok {
			ring = append(ring, pt)
			if n >= 0 && len(ring) > n {
				ring = ring[1:]
			}
		}
	}
	return ring
}

// Report records an incident report like the bash REPORT_LOG line, in a log
// opened for the report file.
func (l *Log) Report(actor, desc string) {
	l.AppendRaw(fmt.Sprintf("[%s] ACTOR=%s DESC=%s", time.Now().Format("2006-01-02 15:04:05"), Sanitize(actor), Sanitize(desc)))
}

// ValidIP accepts the same characters as the bash check, and then requires a
// real IPv4/IPv6 address or CIDR range.
func ValidIP(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.' || r == '/') {
			return false
		}
	}
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

// LocalBlock adds an address to the local blocklist file (read by the gate).
func LocalBlock(path, ip string) error {
	ip = strings.TrimSpace(ip)
	if IsBlocked(path, ip) {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(ip + "\n")
	return err
}

// Blocklist reads the local blocklist.
func Blocklist(path string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" && !strings.HasPrefix(ln, "#") {
			out = append(out, ln)
		}
	}
	return out
}

// IsBlocked reports whether ip (or a range containing it) is listed.
func IsBlocked(path, ip string) bool {
	addr := net.ParseIP(ip)
	for _, e := range Blocklist(path) {
		if e == ip {
			return true
		}
		if addr != nil {
			if _, n, err := net.ParseCIDR(e); err == nil && n.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// SystemBanCommand returns the ufw or iptables command the bash version ran
// (needs sudo), or nil when neither tool is present.
func SystemBanCommand(ip string) (*exec.Cmd, string) {
	if _, err := exec.LookPath("sudo"); err != nil {
		return nil, ""
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		return exec.Command("sudo", "ufw", "insert", "1", "deny", "from", ip), "ufw"
	}
	if _, err := exec.LookPath("iptables"); err == nil {
		return exec.Command("sudo", "iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"), "iptables"
	}
	return nil, ""
}

// ImportPlain seals the lines of a bash-era plain log into this log, oldest
// first. Used by Migrate my vault.
func (l *Log) ImportPlain(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		if line := Sanitize(sc.Text()); strings.TrimSpace(line) != "" {
			l.AppendRaw(line)
			n++
		}
	}
	return n, sc.Err()
}
