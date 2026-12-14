// Package seclog is the security log, the incident reports and the IP
// blocklist. Phase 1 writes the same plain-text files, in the same line
// format, as the bash version, so both can read each other's logs.
package seclog

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// AuditFunc forwards a log entry to Postgres audit_log, when PG_URL is set.
// It may be nil.
type AuditFunc func(actor, event, detail string)

// Log appends to one security log file.
type Log struct {
	mu     sync.Mutex
	Path   string
	Actor  func() string
	Audit  AuditFunc
	DryRun bool
}

// Sanitize removes control characters so log text can't carry terminal
// escapes onto the screen or break the one-line-per-entry format.
func Sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			b.WriteRune(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Stamp is the bash `date '+%Y-%m-%d %H:%M:%S'`.
func Stamp(t time.Time) string { return t.Format("2006-01-02 15:04:05") }

// Add appends "[time] [LEVEL] message" like the bash log_security, and
// forwards it to the audit log as SEC_<LEVEL>.
func (l *Log) Add(level, msg string) {
	line := fmt.Sprintf("[%s] [%s] %s", Stamp(time.Now()), Sanitize(level), Sanitize(msg))
	AppendLine(&l.mu, l.Path, line)
	if l.Audit != nil && !l.DryRun {
		actor := ""
		if l.Actor != nil {
			actor = l.Actor()
		}
		l.Audit(actor, "SEC_"+level, msg)
	}
}

// AppendLine appends one line to a 600 file.
func AppendLine(mu *sync.Mutex, path, line string) {
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

// Tail returns the last n lines of a file, with control characters removed.
func Tail(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var ring []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		ring = append(ring, Sanitize(sc.Text()))
		if len(ring) > n {
			ring = ring[1:]
		}
	}
	return ring
}

// Report appends an incident report line, like the bash version:
// "[time] ACTOR=<actor> DESC=<desc>".
func Report(path, actor, desc string) {
	AppendLine(nil, path, fmt.Sprintf("[%s] ACTOR=%s DESC=%s", Stamp(time.Now()), Sanitize(actor), Sanitize(desc)))
}

// ValidIP accepts what the bash check accepted (hex digits, colons and
// dots) and additionally requires a real IP address, so nothing odd reaches
// ufw or iptables.
func ValidIP(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F' || r == ':' || r == '.') {
			return false
		}
	}
	return net.ParseIP(s) != nil
}

// LocalBlock adds ip to the blocklist file unless it's already there.
func LocalBlock(path, ip string) error {
	for _, l := range Blocklist(path) {
		if l == ip {
			return nil
		}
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
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// SystemBanCommand returns the firewall command the bash version used, in
// the same order of preference (ufw, then iptables, both through sudo), and
// a short name for the log. It returns nil when neither is available.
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
