// Package config holds the settings and the address book, and reads the
// bash version's files (profile.conf, host.conf, saved_peers.db, pgpass)
// for Migrate my vault.
//
// The bash version ran profile.conf and host.conf with `source`. The Go
// version only ever reads them as data (KEY="value" lines) and never runs
// them. From phase 2 nothing is written back to those files: settings live
// in the passphrase-locked vault.
package config

import (
	"bufio"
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
	RequireApproval bool   // APP_REQUIRE_APPROVAL
	// IdleLockMinutes locks Door 1 after this long without a key press;
	// -1 means never. Range 1 to 1440.
	IdleLockMinutes int
	// The three-hole door. GatePort is the host's UDP port (picked at
	// random on first use); CodeMinutes is how long a session code works
	// (1 to 15); RekeyMinMiB and RekeyMaxMiB bound Door 2's random rotation
	// amount (1 MiB to 1 GiB); SSHDPort is the host's own sshd on 127.0.0.1.
	GatePort    int
	CodeMinutes int
	RekeyMinMiB int
	RekeyMaxMiB int
	SSHDPort    int
	// Door 3, remote control. RCRekeySeconds is how often the host mixes
	// in a fresh exchange (15 to 600). RCIdleMinutes and RCMaxMinutes are
	// how long this device lets itself be controlled: it ends after that
	// long with nothing from the host, and after that long in total (1 to
	// 1440 each).
	RCRekeySeconds int
	RCIdleMinutes  int
	RCMaxMinutes   int
	PGUser         string
	PGName         string
	PGURL          string // from host.conf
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
		Username:        name,
		Device:          host,
		Bio:             "Encrypted node operator",
		Avatar:          "[◈]",
		Theme:           "orangeos",
		FontStyle:       "nerd",
		PGUser:          "postgres",
		PGName:          "orangevault",
		IdleLockMinutes: 15,
		CodeMinutes:     5,
		RekeyMinMiB:     8,
		RekeyMaxMiB:     32,
		SSHDPort:        defaultSSHDPort(),
		RCRekeySeconds:  60,
		RCIdleMinutes:   15,
		RCMaxMinutes:    480,
	}
}

// defaultSSHDPort is 8022 in Termux, where sshd can't use 22 without root,
// and 22 elsewhere.
func defaultSSHDPort() int {
	if os.Getenv("TERMUX_VERSION") != "" || strings.Contains(os.Getenv("PREFIX"), "com.termux") {
		return 8022
	}
	return 22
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

// Normalize fills in missing values and keeps numbers in range.
func (s *Settings) Normalize() {
	d := Defaults()
	for _, f := range []struct {
		v   *string
		def string
	}{
		{&s.Username, d.Username}, {&s.Device, d.Device}, {&s.Avatar, d.Avatar},
		{&s.Theme, d.Theme}, {&s.FontStyle, d.FontStyle}, {&s.PGUser, d.PGUser}, {&s.PGName, d.PGName},
	} {
		if strings.TrimSpace(*f.v) == "" {
			*f.v = f.def
		}
	}
	if s.FontStyle != "ascii" {
		s.FontStyle = "nerd"
	}
	switch {
	case s.IdleLockMinutes == 0:
		s.IdleLockMinutes = d.IdleLockMinutes
	case s.IdleLockMinutes < 0:
		s.IdleLockMinutes = -1
	case s.IdleLockMinutes > 1440:
		s.IdleLockMinutes = 1440
	}
	s.CodeMinutes = clampDefault(s.CodeMinutes, 1, 15, d.CodeMinutes)
	s.RekeyMinMiB = clampDefault(s.RekeyMinMiB, 1, 1024, d.RekeyMinMiB)
	s.RekeyMaxMiB = clampDefault(s.RekeyMaxMiB, 1, 1024, d.RekeyMaxMiB)
	if s.RekeyMaxMiB < s.RekeyMinMiB {
		s.RekeyMaxMiB = s.RekeyMinMiB
	}
	s.SSHDPort = clampDefault(s.SSHDPort, 1, 65535, d.SSHDPort)
	s.RCRekeySeconds = clampDefault(s.RCRekeySeconds, 15, 600, d.RCRekeySeconds)
	s.RCIdleMinutes = clampDefault(s.RCIdleMinutes, 1, 1440, d.RCIdleMinutes)
	s.RCMaxMinutes = clampDefault(s.RCMaxMinutes, 1, 1440, d.RCMaxMinutes)
	if s.GatePort != 0 && (s.GatePort < 1024 || s.GatePort > 65535) {
		s.GatePort = 0
	}
}

// clampDefault gives def for an unset (zero) value and keeps the rest in
// range.
func clampDefault(v, lo, hi, def int) int {
	switch {
	case v == 0:
		return def
	case v < lo:
		return lo
	case v > hi:
		return hi
	}
	return v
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
// already in the list.
func HasPeer(list []Peer, p Peer) bool {
	for _, q := range list {
		if q.Target == p.Target && q.SSHPort == p.SSHPort && q.RemotePG == p.RemotePG && q.LocalPort == p.LocalPort {
			return true
		}
	}
	return false
}

// CleanPeer strips the characters the bash file format could not hold.
func CleanPeer(p Peer) Peer {
	r := strings.NewReplacer("|", "", "\n", "", "\r", "")
	for _, v := range []*string{&p.Label, &p.Target, &p.SSHPort, &p.RemotePG, &p.LocalPort, &p.DBUser, &p.DBName} {
		*v = Clean(r.Replace(*v))
	}
	return p
}

// RemovePeer deletes the n-th profile (1-based). It reports whether one was
// removed.
func RemovePeer(list []Peer, n int) ([]Peer, bool) {
	if n < 1 || n > len(list) {
		return list, false
	}
	out := append([]Peer{}, list[:n-1]...)
	return append(out, list[n:]...), true
}

// PgpassEntry is one line of a libpq password file.
type PgpassEntry struct {
	Host, Port, DB, User, Password string
}

// ParsePgpass reads a libpq password file (fields split on unescaped
// colons, with \: and \\ escapes).
func ParsePgpass(path string) []PgpassEntry {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []PgpassEntry
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var fields []string
		var cur strings.Builder
		esc := false
		for _, r := range line {
			switch {
			case esc:
				cur.WriteRune(r)
				esc = false
			case r == '\\':
				esc = true
			case r == ':' && len(fields) < 4:
				fields = append(fields, cur.String())
				cur.Reset()
			default:
				cur.WriteRune(r)
			}
		}
		fields = append(fields, cur.String())
		if len(fields) != 5 {
			continue
		}
		out = append(out, PgpassEntry{fields[0], fields[1], fields[2], fields[3], fields[4]})
	}
	return out
}
