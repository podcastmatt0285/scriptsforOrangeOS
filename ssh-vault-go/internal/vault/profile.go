package vault

import (
	"encoding/json"
	"os"
	"os/user"
	"strings"
	"time"
)

// Profile is the small, non-secret part of the settings that is needed
// before the vault is open: how the Door 1 screen looks and whose device it
// is. It holds no keys, passwords or addresses.
type Profile struct {
	Username string `json:"username"`
	Device   string `json:"device"`
	Theme    string `json:"theme"`
	Glyphs   string `json:"glyphs"` // "nerd" or "ascii"
	// SSHFP is the classic-mode SSH key's fingerprint, so --status can show
	// it without the passphrase. A fingerprint is public.
	SSHFP string `json:"ssh_fp,omitempty"`
}

// DefaultProfile matches the bash defaults ($USER, hostname, orangeos, nerd).
func DefaultProfile() Profile {
	name := os.Getenv("USER")
	if name == "" {
		if u, err := user.Current(); err == nil {
			name = u.Username
		}
	}
	if name == "" {
		name = "operator"
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "orangeos-node"
	}
	return Profile{Username: name, Device: host, Theme: "orangeos", Glyphs: "nerd"}
}

// LoadProfile reads the profile, falling back to defaults. It is read as
// data only.
func LoadProfile(path string) Profile {
	p := DefaultProfile()
	raw, err := os.ReadFile(path)
	if err != nil {
		return p
	}
	var q Profile
	if json.Unmarshal(raw, &q) != nil {
		return p
	}
	if s := cleanField(q.Username); s != "" {
		p.Username = s
	}
	if s := cleanField(q.Device); s != "" {
		p.Device = s
	}
	if q.Theme != "" {
		p.Theme = q.Theme
	}
	if q.Glyphs == "ascii" || q.Glyphs == "nerd" {
		p.Glyphs = q.Glyphs
	}
	p.SSHFP = cleanField(q.SSHFP)
	return p
}

// Save writes the profile with mode 600.
func (p Profile) Save(path string) error {
	p.Username = cleanField(p.Username)
	p.Device = cleanField(p.Device)
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'))
}

// cleanField strips control characters and quotes and limits length, so a
// name can never smuggle terminal escapes onto the screen.
func cleanField(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '"' {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if r := []rune(out); len(r) > 64 {
		out = string(r[:64])
	}
	return out
}

// CleanText is cleanField for other free-text fields (bio, avatar, labels).
func CleanText(s string, maxRunes int) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if r := []rune(out); len(r) > maxRunes {
		out = string(r[:maxRunes])
	}
	return out
}

// Lockout is the failed-unlock state. It lives outside the vault so it
// survives restarts. Tampering with it only removes the waiting time; the
// Argon2id cost of every guess stays.
type Lockout struct {
	Fails       int   `json:"fails"`
	LockedUntil int64 `json:"locked_until"`
	LastFail    int64 `json:"last_fail"`
	SinceUnlock int   `json:"since_unlock"` // failures since the last good unlock, reported after unlock
}

// Lockout rules (fixed by design): back off 1 s, 2 s, 4 s ... and lock for
// 15 minutes after 5 wrong passphrases in a row.
const (
	MaxFails     = 5
	LockDuration = 15 * time.Minute
)

// LoadLockout reads the lockout state.
func LoadLockout(path string) Lockout {
	var l Lockout
	raw, err := os.ReadFile(path)
	if err != nil {
		return l
	}
	_ = json.Unmarshal(raw, &l)
	if l.Fails < 0 {
		l.Fails = 0
	}
	return l
}

// Save writes the lockout state.
func (l Lockout) Save(path string) error {
	b, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// Locked reports whether the app is in its 15-minute lock, and until when.
func (l Lockout) Locked(now time.Time) (bool, time.Time) {
	if l.LockedUntil > now.Unix() {
		return true, time.Unix(l.LockedUntil, 0)
	}
	return false, time.Time{}
}

// Delay is how long to wait before checking the next guess.
func (l Lockout) Delay() time.Duration {
	if l.Fails <= 0 {
		return 0
	}
	d := time.Second << uint(min(l.Fails-1, 10))
	if d > 30*time.Second {
		d = 30 * time.Second
	}
	return d
}

// Fail records a wrong passphrase.
func (l *Lockout) Fail(now time.Time) {
	l.Fails++
	l.SinceUnlock++
	l.LastFail = now.Unix()
	if l.Fails >= MaxFails {
		l.LockedUntil = now.Add(LockDuration).Unix()
		l.Fails = 0
	}
}

// Succeed clears the counters after a good unlock and returns how many
// failures happened since the last good one.
func (l *Lockout) Succeed() int {
	n := l.SinceUnlock
	*l = Lockout{}
	return n
}
