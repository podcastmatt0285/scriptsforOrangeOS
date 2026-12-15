// Package core holds the state the bash version kept in global variables:
// paths, settings, the security log and the active tunnel, plus the small
// helpers every desk uses.
//
// From phase 2 everything private sits in the Door 1 vault. Until the vault
// is open the Env knows only the public profile (name, device, look); the
// settings, address book, SSH key, Postgres passwords and logs appear when
// the vault opens and are wiped again by Lock.
package core

import (
	"context"
	"errors"
	"fmt"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/catalog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/paths"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/seclog"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/sshx"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/telemetry"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

// Version is the app version shown on screen and by --version.
const Version = "1.0.2"

// ErrLocked is returned by actions that need the vault open.
var ErrLocked = errors.New("the vault is locked")

// Env is one running ssh-vault.
type Env struct {
	P       paths.Paths
	Profile vault.Profile
	// S is the working copy of the settings. Before unlock it holds the
	// defaults with the profile's name and look; after unlock it is the
	// vault's copy. SaveSettings writes it back.
	S       config.Settings
	V       *vault.Vault // nil while locked
	Log     *seclog.Log  // nil while locked (every method is nil-safe)
	Reports *seclog.Log
	Tunnel  sshx.Tunnel
	// Door is the open three-hole session, if any.
	Door *Door
	// DoorStore keeps a host's hole 2. Nil means Postgres at S.PGURL, the
	// only store the app uses; tests put one in memory here.
	DoorStore door.Hole2Store
	DryRun    bool

	// meta is the name and database the logs stamp on each line. The
	// logs are written from session goroutines too, so they read this
	// copy, kept under its own lock, and never e.S.
	meta logMeta
}

type logMeta struct {
	mu          sync.Mutex
	user, pgURL string
}

func (m *logMeta) set(user, pgURL string) {
	m.mu.Lock()
	m.user, m.pgURL = user, pgURL
	m.mu.Unlock()
}

func (m *logMeta) get() (string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.user, m.pgURL
}

// New prepares the folders and reads the public profile. Nothing secret is
// loaded until the vault opens.
func New(p paths.Paths, dryRun bool) (*Env, error) {
	if err := p.Ensure(); err != nil {
		return nil, err
	}
	// Short-lived files from a run that crashed must not outlive it.
	p.WipeRunDir()
	e := &Env{P: p, Profile: vault.LoadProfile(p.Profile), DryRun: dryRun}
	e.S = e.lockedSettings()
	catalog.PasswordFor = func(host, port, db, user string) string {
		if e.V == nil {
			return ""
		}
		return e.V.Data.PGPassword(host, port, db, user)
	}
	return e, nil
}

func (e *Env) lockedSettings() config.Settings {
	s := config.Defaults()
	s.Username = e.Profile.Username
	s.Device = e.Profile.Device
	if e.Profile.Theme != "" {
		s.Theme = e.Profile.Theme
	}
	if e.Profile.Glyphs != "" {
		s.FontStyle = e.Profile.Glyphs
	}
	return s
}

// HasVault reports whether Door 1 has been set up on this device.
func (e *Env) HasVault() bool { return vault.Exists(e.P.Vault) }

// CanMigrate reports whether bash-era files are waiting to be moved in.
func (e *Env) CanMigrate() bool { return !e.HasVault() && e.P.LegacyExists() }

// Unlocked reports whether the vault is open.
func (e *Env) Unlocked() bool { return e.V != nil && e.V.Unlocked() }

// Lockout is the persisted wrong-passphrase state.
func (e *Env) Lockout() vault.Lockout { return vault.LoadLockout(e.P.Lockout) }

// UnlockResult says what happened to one passphrase try.
type UnlockResult struct {
	Err error
	// Wait is how long the app must refuse new tries (back-off or the
	// 15-minute lock). Zero when the next try may come at once.
	Wait time.Duration
	// Locked is true when this try started the 15-minute lock.
	Locked bool
	// FailsBefore is how many wrong passphrases came before this good one.
	FailsBefore int
}

// CheckPassphrase runs the slow Argon2id check. It touches no Env state,
// so the TUI can run it in the background and hand the result to
// FinishUnlock.
func CheckPassphrase(path string, pass []byte) (*vault.Vault, error) {
	return vault.Open(path, pass)
}

// FinishUnlock records the outcome of CheckPassphrase: the lockout counter
// on failure, and on success the open vault, logs and SSH key.
func (e *Env) FinishUnlock(v *vault.Vault, err error, now time.Time) UnlockResult {
	lo := vault.LoadLockout(e.P.Lockout)
	if err != nil {
		if !errors.Is(err, vault.ErrWrongPassphrase) {
			return UnlockResult{Err: err}
		}
		lo.Fail(now)
		_ = lo.Save(e.P.Lockout)
		if locked, until := lo.Locked(now); locked {
			return UnlockResult{Err: err, Wait: until.Sub(now), Locked: true}
		}
		return UnlockResult{Err: err, Wait: lo.Delay()}
	}
	fails := lo.Succeed()
	_ = lo.Save(e.P.Lockout)
	if oerr := e.open(v); oerr != nil {
		e.Lock()
		return UnlockResult{Err: oerr}
	}
	if fails > 0 {
		e.Security("WARN", fmt.Sprintf("%d wrong passphrase(s) since the last unlock", fails))
	}
	if !e.DryRun {
		_ = e.V.Save() // records LastUnlock
	}
	return UnlockResult{FailsBefore: fails}
}

// open adopts an unlocked vault: settings, logs and the classic-mode key.
func (e *Env) open(v *vault.Vault) error {
	e.V = v
	e.S = v.Data.Settings
	e.S.Normalize()
	e.Log = seclog.Open(e.P.SecurityLog, v.SubKey("security-log"))
	e.Log.DryRun = e.DryRun
	e.meta.set(e.S.Username, e.S.PGURL)
	meta := &e.meta
	e.Log.Actor = func() string { u, _ := meta.get(); return u }
	e.Log.Audit = func(actor, ev, detail string) {
		if _, uri := meta.get(); uri != "" {
			catalog.DB{URI: uri}.Audit(context.Background(), actor, ev, detail)
		}
	}
	e.Reports = seclog.Open(e.P.ReportLog, v.SubKey("incident-log"))
	e.Reports.DryRun = e.DryRun
	v.Data.LastUnlock = time.Now()
	return e.EnsureKeys()
}

// Create sets up Door 1 for the first time with the given passphrase.
func (e *Env) Create(pass []byte) error {
	if e.HasVault() {
		return errors.New("a vault already exists")
	}
	if e.DryRun {
		return errors.New("dry run: no vault is created")
	}
	v, err := vault.Create(e.P.Vault, pass, vault.Data{Settings: e.S})
	if err != nil {
		return err
	}
	if err := e.open(v); err != nil {
		e.Lock()
		return err
	}
	_ = e.Profile.Save(e.P.Profile)
	e.Security("AUTH", "Door 1 vault created for "+e.S.Username+"@"+e.S.Device)
	return nil
}

// Lock closes Door 1: ends the tunnel, wipes the short-lived files and the
// keys in memory, and goes back to the public profile.
func (e *Env) Lock() {
	e.CloseSession("Door 1 locked on " + e.S.Device)
	e.CloseTunnel()
	e.P.WipeRunDir()
	e.Log.Close()
	e.Reports.Close()
	e.Log, e.Reports = nil, nil
	if e.V != nil {
		e.V.Lock()
		e.V = nil
	}
	e.S = e.lockedSettings()
}

// SaveSettings writes the working settings into the vault and refreshes the
// public profile. It is the bash save_profile.
func (e *Env) SaveSettings() error {
	if e.V == nil {
		return ErrLocked
	}
	e.S.Normalize()
	e.meta.set(e.S.Username, e.S.PGURL)
	e.V.Data.Settings = e.S
	e.Profile.Username = e.S.Username
	e.Profile.Device = e.S.Device
	e.Profile.Theme = e.S.Theme
	e.Profile.Glyphs = e.S.FontStyle
	if e.DryRun {
		return nil
	}
	if err := e.V.Save(); err != nil {
		return err
	}
	return e.Profile.Save(e.P.Profile)
}

// SaveLook stores only the theme and glyphs. It works while locked too,
// because the look is public and the Door 1 screen uses it.
func (e *Env) SaveLook() error {
	if e.V != nil {
		return e.SaveSettings()
	}
	e.Profile.Theme = e.S.Theme
	e.Profile.Glyphs = e.S.FontStyle
	if e.DryRun {
		return nil
	}
	return e.Profile.Save(e.P.Profile)
}

// ChangePassphrase re-locks the vault under a new passphrase and re-seals
// the logs, whose keys come from the vault key.
func (e *Env) ChangePassphrase(oldPass, newPass []byte) error {
	if e.V == nil {
		return ErrLocked
	}
	if e.Door.Active() {
		return errors.New("close the open session first; its seeds are sealed under the current passphrase")
	}
	if e.DryRun {
		return nil
	}
	secLines, repLines := e.Log.Tail(-1), e.Reports.Tail(-1)
	if err := e.V.ChangePassphrase(oldPass, newPass); err != nil {
		return err
	}
	reseal := func(old *seclog.Log, path, purpose string, lines []string) (*seclog.Log, error) {
		tmp := path + ".new"
		_ = os.Remove(tmp)
		nl := seclog.Open(tmp, e.V.SubKey(purpose))
		for _, line := range lines {
			nl.AppendRaw(line)
		}
		nl.Close()
		old.Close()
		if len(lines) > 0 {
			if err := os.Rename(tmp, path); err != nil {
				return nil, err
			}
		} else {
			_ = os.Remove(tmp)
			_ = os.Remove(path)
		}
		l := seclog.Open(path, e.V.SubKey(purpose))
		if old != nil {
			l.Actor, l.Audit, l.DryRun = old.Actor, old.Audit, old.DryRun
		}
		return l, nil
	}
	var err error
	if e.Log, err = reseal(e.Log, e.P.SecurityLog, "security-log", secLines); err != nil {
		return err
	}
	if e.Reports, err = reseal(e.Reports, e.P.ReportLog, "incident-log", repLines); err != nil {
		return err
	}
	e.Security("AUTH", "Door 1 passphrase changed")
	return nil
}

// Peers is the address book (the bash saved_peers.db).
func (e *Env) Peers() []config.Peer {
	if e.V == nil {
		return nil
	}
	return e.V.Data.Peers
}

// AddPeer saves a host profile unless the same one is already there.
func (e *Env) AddPeer(p config.Peer) error {
	if e.V == nil {
		return ErrLocked
	}
	p = config.CleanPeer(p)
	p.Legacy = false
	if config.HasPeer(e.V.Data.Peers, p) {
		return nil
	}
	e.V.Data.Peers = append(e.V.Data.Peers, p)
	if e.DryRun {
		return nil
	}
	return e.V.Save()
}

// RemovePeer deletes the n-th host profile (1-based).
func (e *Env) RemovePeer(n int) (bool, error) {
	if e.V == nil {
		return false, ErrLocked
	}
	list, ok := config.RemovePeer(e.V.Data.Peers, n)
	if !ok {
		return false, nil
	}
	e.V.Data.Peers = list
	if e.DryRun {
		return true, nil
	}
	return true, e.V.Save()
}

// SetPGPassword stores a Postgres password inside the vault (where the bash
// version wrote a chmod 600 pgpass file). An empty password removes it.
func (e *Env) SetPGPassword(host, port, db, user, pass string) error {
	if e.V == nil {
		return ErrLocked
	}
	k := vault.PGPasswordKey(host, port, db, user)
	if pass == "" {
		delete(e.V.Data.PGPasswords, k)
	} else {
		e.V.Data.PGPasswords[k] = pass
	}
	if e.DryRun {
		return nil
	}
	return e.V.Save()
}

// LegacyKeys finds the bash-era keys for old .v512 files (nil if none).
func (e *Env) LegacyKeys() v512.LegacyKeys {
	if e.V == nil {
		return nil
	}
	return e.V.Data.Legacy.Lookup()
}

// HasLegacyKeys reports whether old .v512 files can be opened.
func (e *Env) HasLegacyKeys() bool { return e.LegacyKeys() != nil }

// Theme is the current colour scheme.
func (e *Env) Theme() theme.Theme { return theme.Get(e.S.Theme, e.S.FontStyle) }

// Security is the bash log_security.
func (e *Env) Security(level, msg string) { e.Log.Add(level, msg) }

// Report files an incident report.
func (e *Env) Report(actor, desc string) { e.Reports.Report(actor, desc) }

// Audit is the bash log_audit against a given database.
func (e *Env) Audit(uri, event, detail string) {
	if e.DryRun || uri == "" {
		return
	}
	catalog.DB{URI: uri}.Audit(context.Background(), e.S.Username, event, detail)
}

// EnsureKeys makes the classic-mode Ed25519 key if the vault has none, and
// writes it to the short-lived run folder for ssh to read.
func (e *Env) EnsureKeys() error {
	if e.V == nil {
		return ErrLocked
	}
	if e.V.Data.SSHKey == "" {
		if err := e.generateSSHKey(e.S.Username + "@" + e.S.Device); err != nil {
			return err
		}
	}
	return e.writeRunKey()
}

func (e *Env) writeRunKey() error {
	if err := os.MkdirAll(e.P.RunDir, 0o700); err != nil {
		return err
	}
	if err := vault.WriteFileAtomic(e.P.RunSSHKey, []byte(e.V.Data.SSHKey)); err != nil {
		return err
	}
	return vault.WriteFileAtomic(e.P.RunSSHPub, []byte(strings.TrimSpace(e.V.Data.SSHPub)+"\n"))
}

// generateSSHKey uses ssh-keygen when present (exactly as bash did) and
// otherwise makes the key in Go. The result goes into the vault.
func (e *Env) generateSSHKey(comment string) error {
	var priv, pub string
	if sshx.Have("ssh-keygen") {
		if err := os.MkdirAll(e.P.RunDir, 0o700); err != nil {
			return err
		}
		dir, err := os.MkdirTemp(e.P.RunDir, "keygen-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		kp := filepath.Join(dir, "id_ed25519")
		cmd := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-a", "100", "-f", kp, "-N", "", "-C", comment)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("ssh-keygen: %v: %s", err, strings.TrimSpace(string(out)))
		}
		pb, err := os.ReadFile(kp)
		if err != nil {
			return err
		}
		ub, err := os.ReadFile(kp + ".pub")
		if err != nil {
			return err
		}
		priv, pub = string(pb), strings.TrimSpace(string(ub))
		_ = os.WriteFile(kp, make([]byte, len(pb)), 0o600)
	} else {
		var err error
		priv, pub, err = sshx.GenerateKey(comment)
		if err != nil {
			return err
		}
	}
	e.V.Data.SSHKey, e.V.Data.SSHPub, e.V.Data.SSHComment = priv, pub, comment
	e.Profile.SSHFP = sshx.Fingerprint(pub)
	if e.DryRun {
		return nil
	}
	if err := e.V.Save(); err != nil {
		return err
	}
	return e.Profile.Save(e.P.Profile)
}

// PubKey returns the public key line, or "".
func (e *Env) PubKey() string {
	if e.V == nil {
		return ""
	}
	return strings.TrimSpace(e.V.Data.SSHPub)
}

// SSHFingerprint is the bash get_ssh_fp. While locked it shows the
// fingerprint remembered in the public profile.
func (e *Env) SSHFingerprint() string {
	pub := e.PubKey()
	if pub == "" {
		if e.Profile.SSHFP != "" {
			return e.Profile.SSHFP
		}
		return "no-ed25519-key"
	}
	return sshx.Fingerprint(pub)
}

// ResignSSH is the bash force_resign_ssh_key: a fresh key, recorded in
// vault_users when PG_URL is set.
func (e *Env) ResignSSH() (string, error) {
	if e.V == nil {
		return "", ErrLocked
	}
	if e.DryRun {
		return "", nil
	}
	comment := fmt.Sprintf("%s@%s-%s", e.S.Username, e.S.Device, time.Now().Format("20060102"))
	if err := e.generateSSHKey(comment); err != nil {
		return "", err
	}
	if err := e.writeRunKey(); err != nil {
		return "", err
	}
	if e.S.PGURL != "" {
		_ = catalog.DB{URI: e.S.PGURL}.UpdatePubkey(context.Background(), e.S.Username, e.PubKey())
	}
	fp := e.SSHFingerprint()
	e.Security("KEYSIGN", "Forced new Ed25519 key signing: "+fp)
	return fp, nil
}

// SSHOptions is the bash build_hardened_ssh_opts for the current state.
func (e *Env) SSHOptions(scp bool) []string {
	return sshx.Hardened(sshx.Options{
		KnownHosts:  e.P.KnownHosts,
		KeyPath:     e.P.RunSSHKey,
		ControlPath: e.Tunnel.Sock,
		Port:        e.Tunnel.SSHPort,
		SCP:         scp,

		HostKeyAlias: e.Tunnel.Alias,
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

// CryptoEngine is what --status prints on its Crypto line. The Go build
// carries its own ciphers (Argon2id, XChaCha20-Poly1305) and still reads
// the old openssl and gpg .v512 files.
const CryptoEngine = "go (built-in: Argon2id, XChaCha20-Poly1305; reads old openssl/gpg .v512)"
