// Package core holds the state the bash version kept in global variables:
// paths, settings, the 512 key store, the security log and the active
// tunnel, plus the small helpers every desk uses.
package core

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/catalog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/seclog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
)

// Version is the app version shown on screen and by --version.
const Version = "0.3.0"

// Env is one running ssh-vault.
type Env struct {
	P      paths.Paths
	S      config.Settings
	Keys   v512.Store
	Log    *seclog.Log
	Tunnel sshx.Tunnel
	DryRun bool
}

// New prepares the folders and loads the settings.
func New(p paths.Paths, dryRun bool) (*Env, error) {
	if err := p.Ensure(); err != nil {
		return nil, err
	}
	// psql used PGPASSFILE; pgconn reads the same variable.
	_ = os.Setenv("PGPASSFILE", p.Pgpass)
	e := &Env{
		P:      p,
		S:      config.Load(p.ProfileConf, p.HostConf),
		Keys:   v512.Store{KeyDir: p.KeyDir, ArchiveDir: p.ArchiveDir, DryRun: dryRun},
		DryRun: dryRun,
	}
	e.Log = &seclog.Log{Path: p.SecurityLog, DryRun: dryRun, Actor: func() string { return e.S.Username }}
	e.Log.Audit = func(actor, ev, detail string) {
		if e.S.PGURL != "" {
			catalog.DB{URI: e.S.PGURL}.Audit(context.Background(), actor, ev, detail)
		}
	}
	return e, nil
}

// Theme is the current colour scheme.
func (e *Env) Theme() theme.Theme { return theme.Get(e.S.Theme, e.S.FontStyle) }

// SaveProfile writes profile.conf.
func (e *Env) SaveProfile() error { return e.S.SaveProfile(e.P.ProfileConf) }

// Security is the bash log_security.
func (e *Env) Security(level, msg string) { e.Log.Add(level, msg) }

// Audit is the bash log_audit against a given database.
func (e *Env) Audit(uri, event, detail string) {
	if e.DryRun || uri == "" {
		return
	}
	catalog.DB{URI: uri}.Audit(context.Background(), e.S.Username, event, detail)
}

// EnsureKeys is the bash ensure_triple_512_keys: the 512 epoch and the
// Ed25519 SSH key.
func (e *Env) EnsureKeys() error {
	if err := e.Keys.Ensure(); err != nil {
		return err
	}
	if _, err := os.Stat(e.P.SSHKey); err == nil {
		return nil
	}
	return e.generateSSHKey(e.S.Username + "@" + e.S.Device)
}

// generateSSHKey uses ssh-keygen when present (exactly as bash did) and
// otherwise makes the key in Go.
func (e *Env) generateSSHKey(comment string) error {
	_ = os.Remove(e.P.SSHKey)
	_ = os.Remove(e.P.SSHPubKey)
	if sshx.Have("ssh-keygen") {
		cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-a", "100", "-f", e.P.SSHKey, "-N", "", "-C", comment)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("ssh-keygen: %v: %s", err, strings.TrimSpace(string(out)))
		}
	} else {
		priv, pub, err := sshx.GenerateKey(comment)
		if err != nil {
			return err
		}
		if err := os.WriteFile(e.P.SSHKey, []byte(priv), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(e.P.SSHPubKey, []byte(pub+"\n"), 0o644); err != nil {
			return err
		}
	}
	return os.Chmod(e.P.SSHKey, 0o600)
}

// PubKey returns the public key line, or "".
func (e *Env) PubKey() string {
	b, err := os.ReadFile(e.P.SSHPubKey)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// SSHFingerprint is the bash get_ssh_fp.
func (e *Env) SSHFingerprint() string {
	pub := e.PubKey()
	if pub == "" {
		return "no-ed25519-key"
	}
	return sshx.Fingerprint(pub)
}

// ResignSSH is the bash force_resign_ssh_key: a fresh key whose comment
// carries the epoch, recorded in vault_users when PG_URL is set.
func (e *Env) ResignSSH(epoch string) (string, error) {
	if epoch == "" {
		epoch = e.Keys.Epoch()
	}
	if e.DryRun {
		return "", nil
	}
	if err := e.generateSSHKey(fmt.Sprintf("%s@%s-ep%s", e.S.Username, e.S.Device, epoch)); err != nil {
		return "", err
	}
	if e.S.PGURL != "" {
		ep, _ := strconv.Atoi(epoch)
		_ = catalog.DB{URI: e.S.PGURL}.UpdatePubkey(context.Background(), e.S.Username, e.PubKey(), ep)
	}
	fp := e.SSHFingerprint()
	e.Security("KEYSIGN", "Forced new Ed25519 key signing: "+fp)
	return fp, nil
}

// SSHOptions is the bash build_hardened_ssh_opts for the current state.
func (e *Env) SSHOptions(scp bool) []string {
	return sshx.Hardened(sshx.Options{
		KnownHosts:  e.P.KnownHosts,
		KeyPath:     e.P.SSHKey,
		ControlPath: e.Tunnel.Sock,
		Port:        e.Tunnel.SSHPort,
		SCP:         scp,
	})
}

// CheckTunnel drops the tunnel state when its ControlMaster has gone.
func (e *Env) CheckTunnel() {
	if e.Tunnel.Sock != "" && !e.Tunnel.Check() {
		_ = os.Remove(e.Tunnel.Sock)
		e.Tunnel = sshx.Tunnel{}
	}
}

// CloseTunnel ends the active tunnel.
func (e *Env) CloseTunnel() {
	if e.Tunnel.Sock != "" {
		e.Tunnel.Close()
	}
	e.Tunnel = sshx.Tunnel{}
}

// ActivePGURI is the bash get_active_pg_uri (without the liveness check,
// which callers do with CheckTunnel when it matters).
func (e *Env) ActivePGURI() string {
	if e.Tunnel.LocalPort != "" {
		return fmt.Sprintf("postgresql://%s@127.0.0.1:%s/%s", e.S.PGUser, e.Tunnel.LocalPort, e.S.PGName)
	}
	return e.S.PGURL
}

// DB is the active database.
func (e *Env) DB() catalog.DB { return catalog.DB{URI: e.ActivePGURI()} }

// PostgresStatus is the bash check_postgres_status.
func (e *Env) PostgresStatus(ctx context.Context) string {
	uri := e.ActivePGURI()
	if uri == "" {
		return "UNCONFIGURED"
	}
	if (catalog.DB{URI: uri}).Ping(ctx) {
		return "ONLINE"
	}
	return "OFFLINE"
}

// Status is what the dashboards show at the top, gathered in one go.
type Status struct {
	PG         string
	Alerts     int
	PGExposed  bool
	TunnelGone bool
}

// Gather checks the tunnel, Postgres and the intrusion signals. It is
// slow (network), so the TUI runs it in the background, on copies of the
// state it needs: the tunnel, the database it uses and the fallback
// database (PG_URL) for when the tunnel has gone.
func Gather(ctx context.Context, tunnel sshx.Tunnel, pgURI, fallback string) Status {
	st := Status{}
	if tunnel.Sock != "" && !tunnel.Check() {
		st.TunnelGone = true
		pgURI = fallback
	}
	if pgURI == "" {
		st.PG = "UNCONFIGURED"
	} else if (catalog.DB{URI: pgURI}).Ping(ctx) {
		st.PG = "ONLINE"
	} else {
		st.PG = "OFFLINE"
	}
	st.PGExposed = telemetry.PostgresExposed()
	st.Alerts = telemetry.IntrusionSignals()
	return st
}

// Clipboard copies text with termux-clipboard-set or xclip, as bash did,
// and returns the name of the clipboard used ("" if none).
func Clipboard(text string) string {
	try := func(name string, args ...string) bool {
		if !sshx.Have(name) {
			return false
		}
		cmd := exec.Command(name, args...)
		cmd.Stdin = strings.NewReader(text)
		return cmd.Run() == nil
	}
	if sshx.Have("termux-clipboard-set") {
		if try("termux-clipboard-set") {
			return "Android"
		}
		return ""
	}
	if try("xclip", "-selection", "clipboard") {
		return "X11"
	}
	return ""
}

// CryptoEngine is what --status prints on its Crypto line. The bash version
// named the openssl or gpg program it found; the Go build carries its own
// AES, SHA-512 and random source, and still reads files gpg sealed.
const CryptoEngine = "go (built-in, openssl-compatible)"
