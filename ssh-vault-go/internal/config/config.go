// Package config reads and writes the bash version's settings files:
// profile.conf, host.conf, saved_peers.db and the libpq pgpass file.
//
// The bash version ran profile.conf and host.conf with `source`. The Go
// version only ever reads them as data (KEY="value" lines) and never runs
// them. Values written here are stripped of characters that a shell would
// expand, so a bash ssh-vault sourcing the same files stays safe.
package config

import (
	"bufio"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// Settings mirrors the bash APP_* and PG_* variables.
type Settings struct {
	Username        string
	Device          string
	Bio             string
	Avatar          string
	Theme           string
	FontStyle       string // "nerd" or "ascii"
	TwoFA           bool   // APP_2FA_ENABLED
	RequireApproval bool   // APP_REQUIRE_APPROVAL
	PGUser          string
	PGName          string
	PGURL           string // from host.conf
}

// Defaults returns the bash version's defaults.
func Defaults() Settings {
	name := os.Getenv("USER")
	if name == "" {
		if u, err := user.Current(); err == nil && u.Username != "" {
			name = u.Username
		} else {
			name = "operator"
		}
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "orangeos-node"
	}
	return Settings{
		Username:  name,
		Device:    host,
		Bio:       "Encrypted node operator",
		Avatar:    "[◈]",
		Theme:     "orangeos",
		FontStyle: "nerd",
		TwoFA:     true,
		PGUser:    "postgres",
		PGName:    "orangevault",
	}
}

// ParseAssignments reads KEY=value lines as plain data. Quotes around the
// value are removed; nothing is expanded or run.
func ParseAssignments(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if !validKey(key) {
			continue
		}
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
			val = val[1 : len(val)-1]
		}
		out[key] = val
	}
	return out
}

func validKey(k string) bool {
	for i, r := range k {
		if !(r == '_' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || i > 0 && r >= '0' && r <= '9') {
			return false
		}
	}
	return k != ""
}

// Load applies profile.conf and then host.conf over the defaults, as the
// bash load_settings did.
func Load(profileConf, hostConf string) Settings {
	s := Defaults()
	for _, p := range []string{profileConf, hostConf} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		s.apply(ParseAssignments(string(b)))
	}
	return s
}

func (s *Settings) apply(m map[string]string) {
	set := func(key string, dst *string) {
		if v, ok := m[key]; ok {
			*dst = v
		}
	}
	set("APP_USERNAME", &s.Username)
	set("APP_DEVICE", &s.Device)
	set("APP_BIO", &s.Bio)
	set("APP_AVATAR", &s.Avatar)
	set("APP_THEME", &s.Theme)
	set("APP_FONT_STYLE", &s.FontStyle)
	set("PG_DB_USER", &s.PGUser)
	set("PG_DB_NAME", &s.PGName)
	set("PG_URL", &s.PGURL)
	if v, ok := m["APP_2FA_ENABLED"]; ok {
		s.TwoFA = v == "1"
	}
	if v, ok := m["APP_REQUIRE_APPROVAL"]; ok {
		s.RequireApproval = v == "1"
	}
}

// Clean removes characters a shell would treat specially inside double
// quotes, plus double quotes and control characters (the bash version
// removed only double quotes).
func Clean(v string) string {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r == '"' || r == '$' || r == '`' || r == '\\':
		case r < 0x20 || r == 0x7f:
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// SaveProfile writes profile.conf in the bash save_profile format.
func (s Settings) SaveProfile(path string) error {
	text := fmt.Sprintf(`APP_USERNAME="%s"
APP_DEVICE="%s"
APP_BIO="%s"
APP_AVATAR="%s"
APP_THEME="%s"
APP_FONT_STYLE="%s"
APP_2FA_ENABLED="%s"
APP_REQUIRE_APPROVAL="%s"
PG_DB_USER="%s"
PG_DB_NAME="%s"
`, Clean(s.Username), Clean(s.Device), Clean(s.Bio), Clean(s.Avatar), Clean(s.Theme),
		Clean(s.FontStyle), boolFlag(s.TwoFA), boolFlag(s.RequireApproval), Clean(s.PGUser), Clean(s.PGName))
	return WriteFile600(path, []byte(text))
}

// SaveHostConf writes host.conf (PG_URL only), as the bash version did.
func SaveHostConf(path, pgURL string) error {
	return WriteFile600(path, []byte(fmt.Sprintf("PG_URL=\"%s\"\n", Clean(pgURL))))
}

// WriteFile600 replaces a file atomically with mode 600.
func WriteFile600(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// Peer is one saved host profile line.
type Peer struct {
	Label     string
	Target    string
	SSHPort   string
	RemotePG  string
	LocalPort string
	DBUser    string
	DBName    string
	Legacy    bool // the older 3-column layout: target|local port
}

// Record is the 7-column saved_peers.db line.
func (p Peer) Record() string {
	return strings.Join([]string{p.Label, p.Target, p.SSHPort, p.RemotePG, p.LocalPort, p.DBUser, p.DBName}, "|")
}

// LoadPeers reads saved_peers.db. Blank lines are skipped, and the numbers
// shown on screen (and typed back) count only the lines kept here.
func LoadPeers(path string) []Peer {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Peer
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		cols := strings.Split(line, "|")
		if strings.TrimSpace(cols[0]) == "" {
			continue
		}
		for len(cols) < 7 {
			cols = append(cols, "")
		}
		p := Peer{Label: cols[0], Target: cols[1], SSHPort: cols[2], RemotePG: cols[3], LocalPort: cols[4], DBUser: cols[5], DBName: cols[6]}
		if p.RemotePG == "" {
			p.Legacy = true
		}
		out = append(out, p)
	}
	return out
}

// Upgrade turns a legacy 3-column entry into a full one, as the bash
// connect wizard intended: the first column is the target (with an
// optional :port) and the second is the local tunnel port.
func (p Peer) Upgrade(defUser, defName string) Peer {
	if !p.Legacy {
		return p
	}
	target := p.Label
	lport := p.Target
	if lport == "" {
		lport = "15432"
	}
	port := "22"
	if i := strings.LastIndex(target, ":"); i > 0 && strings.Count(target, ":") == 1 {
		port = target[i+1:]
		target = target[:i]
	}
	return Peer{Label: target, Target: target, SSHPort: port, RemotePG: "5432", LocalPort: lport, DBUser: defUser, DBName: defName}
}

// HasPeer reports whether a matching profile (same target and ports) is
// already saved.
func HasPeer(path string, p Peer) bool {
	needle := "|" + p.Target + "|" + p.SSHPort + "|" + p.RemotePG + "|" + p.LocalPort + "|"
	b, err := os.ReadFile(path)
	return err == nil && strings.Contains(string(b), needle)
}

// AppendPeer adds a profile line.
func AppendPeer(path string, p Peer) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	rec := p
	for _, v := range []*string{&rec.Label, &rec.Target, &rec.SSHPort, &rec.RemotePG, &rec.LocalPort, &rec.DBUser, &rec.DBName} {
		*v = strings.NewReplacer("|", "", "\n", "", "\r", "").Replace(*v)
	}
	_, err = f.WriteString(rec.Record() + "\n")
	return err
}

// RemovePeer deletes the n-th saved profile (1-based, counted as LoadPeers
// counts). It reports whether a line was removed.
func RemovePeer(path string, n int) (bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	lines := strings.Split(string(b), "\n")
	count := 0
	removed := false
	var kept []string
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			break
		}
		if strings.TrimSpace(strings.Split(line, "|")[0]) != "" {
			count++
			if count == n {
				removed = true
				continue
			}
		}
		kept = append(kept, line)
	}
	if !removed {
		return false, nil
	}
	out := strings.Join(kept, "\n")
	if len(kept) > 0 {
		out += "\n"
	}
	return true, WriteFile600(path, []byte(out))
}

// pgpassEscape escapes a field for the libpq password file.
func pgpassEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `:`, `\:`).Replace(s)
}

// SavePgpass replaces the entry for host:port:db:user with a new password,
// as the bash save_pgpass_entry did. An empty password changes nothing.
func SavePgpass(path, host, port, db, user, pass string) error {
	if pass == "" {
		return nil
	}
	prefix := pgpassEscape(host) + ":" + pgpassEscape(port) + ":" + pgpassEscape(db) + ":" + pgpassEscape(user) + ":"
	b, _ := os.ReadFile(path)
	var kept []string
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, prefix) {
			continue
		}
		kept = append(kept, line)
	}
	kept = append(kept, prefix+pgpassEscape(strings.NewReplacer("\n", "", "\r", "").Replace(pass)))
	return WriteFile600(path, []byte(strings.Join(kept, "\n")+"\n"))
}
