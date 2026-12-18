// Package paths holds every file location ssh-vault uses.
//
// From phase 2 the private data lives in one passphrase-locked vault file.
// The bash-era files are read only by Migrate my vault, which then moves
// them into a .bash-backup folder beside the original.
package paths

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
)

// Paths is the set of locations for one user.
type Paths struct {
	ConfigDir string // ~/.config/ssh-vault
	DataDir   string // ~/.local/share/ssh-vault
	RunDir    string // ~/.local/share/ssh-vault/run (short-lived files, wiped on lock)
	Downloads string // ~/.local/share/ssh-vault/downloads

	Vault       string // the passphrase-locked vault
	Profile     string // name and look, shown before unlock (no secrets)
	Lockout     string // wrong-passphrase counter, survives restarts
	KnownHosts  string // classic-mode pinned host keys (public)
	BlockedIPs  string // local IP blocklist
	SecurityLog string // sealed security log
	ReportLog   string // sealed incident reports

	// RunSSHKey and RunSSHPub are the classic-mode SSH key, written out of
	// the vault while it is open because ssh reads keys from files.
	RunSSHKey string
	RunSSHPub string

	// Bash-era files, read only by migration.
	LegacyProfile   string
	LegacyHostConf  string
	LegacyPeers     string
	LegacyPgpass    string
	LegacyTOTP      string
	LegacyKeyDir    string
	LegacySecLog    string
	LegacyReportLog string

	// Where migration moves the bash-era files.
	BackupConfigDir string
	BackupDataDir   string
}

// Default returns the paths for the current user, honouring the XDG
// variables the same way the bash version did. Short-lived runtime files
// (such as the classic-mode SSH key) prefer a RAM-backed tmpfs directory
// when available.
func Default() Paths {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		if u, uerr := user.Current(); uerr == nil && u.HomeDir != "" {
			home = u.HomeDir
		} else {
			home = "/root"
		}
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(home, ".config")
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(home, ".local", "share")
	}
	cfgDir := filepath.Join(cfg, "ssh-vault")
	dataDir := filepath.Join(data, "ssh-vault")
	return NewWithRunDir(cfgDir, dataDir, defaultRunDir(dataDir))
}

func defaultRunDir(dataDir string) string {
	if rt := os.Getenv("XDG_RUNTIME_DIR"); rt != "" {
		if fi, err := os.Stat(rt); err == nil && fi.IsDir() {
			return filepath.Join(rt, "ssh-vault")
		}
	}
	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() {
		dir := filepath.Join("/dev/shm", fmt.Sprintf("ssh-vault-%d", os.Getuid()))
		if err := os.MkdirAll(dir, 0o700); err == nil {
			if lfi, lerr := os.Lstat(dir); lerr == nil && lfi.Mode().IsDir() && lfi.Mode()&os.ModeSymlink == 0 {
				_ = os.Chmod(dir, 0o700)
				return dir
			}
		}
	}
	return filepath.Join(dataDir, "run")
}

// New builds the paths under the given config and data folders.
func New(configDir, dataDir string) Paths {
	return NewWithRunDir(configDir, dataDir, filepath.Join(dataDir, "run"))
}

// NewWithRunDir builds the paths with an explicit runtime directory.
func NewWithRunDir(configDir, dataDir, run string) Paths {
	if run == "" {
		run = filepath.Join(dataDir, "run")
	}
	return Paths{
		ConfigDir: configDir,
		DataDir:   dataDir,
		RunDir:    run,
		Downloads: filepath.Join(dataDir, "downloads"),

		Vault:       filepath.Join(configDir, "vault.v1"),
		Profile:     filepath.Join(configDir, "profile.json"),
		Lockout:     filepath.Join(configDir, "lockout.json"),
		KnownHosts:  filepath.Join(configDir, "known_hosts"),
		BlockedIPs:  filepath.Join(configDir, "blocked_ips.conf"),
		SecurityLog: filepath.Join(dataDir, "security.sealed.log"),
		ReportLog:   filepath.Join(dataDir, "incident_reports.sealed.log"),

		RunSSHKey: filepath.Join(run, "id_ed25519"),
		RunSSHPub: filepath.Join(run, "id_ed25519.pub"),

		LegacyProfile:   filepath.Join(configDir, "profile.conf"),
		LegacyHostConf:  filepath.Join(configDir, "host.conf"),
		LegacyPeers:     filepath.Join(configDir, "saved_peers.db"),
		LegacyPgpass:    filepath.Join(configDir, "pgpass"),
		LegacyTOTP:      filepath.Join(configDir, "totp.secret"),
		LegacyKeyDir:    filepath.Join(configDir, "keys"),
		LegacySecLog:    filepath.Join(dataDir, "security.log"),
		LegacyReportLog: filepath.Join(dataDir, "incident_reports.log"),

		BackupConfigDir: configDir + ".bash-backup",
		BackupDataDir:   dataDir + ".bash-backup",
	}
}

// Ensure creates the folders with mode 700 and the plain files with mode 600.
func (p Paths) Ensure() error {
	for _, d := range []string{p.ConfigDir, p.DataDir, p.RunDir, p.Downloads} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		_ = os.Chmod(d, 0o700)
	}
	for _, f := range []string{p.KnownHosts, p.BlockedIPs} {
		fh, err := os.OpenFile(f, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		fh.Close()
		_ = os.Chmod(f, 0o600)
	}
	return nil
}

// WipeRunDir removes every short-lived file (such as the classic-mode key
// handed to ssh), overwriting small files first. Called on lock and exit.
func (p Paths) WipeRunDir() {
	entries, err := os.ReadDir(p.RunDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		fp := filepath.Join(p.RunDir, e.Name())
		if e.Type().IsRegular() {
			if fi, err := os.Stat(fp); err == nil && fi.Size() > 0 && fi.Size() < 1<<20 {
				_ = os.WriteFile(fp, make([]byte, fi.Size()), 0o600)
			}
		}
		_ = os.RemoveAll(fp)
	}
}

// LegacyExists reports whether bash-era files are present to migrate.
func (p Paths) LegacyExists() bool {
	for _, f := range []string{p.LegacyProfile, p.LegacyPeers, p.LegacyTOTP, filepath.Join(p.LegacyKeyDir, "master_512.key")} {
		if fi, err := os.Stat(f); err == nil && fi.Size() > 0 {
			return true
		}
	}
	return false
}

// TunnelSock is the ControlMaster socket path for a local tunnel port.
func (p Paths) TunnelSock(localPort string) string {
	return filepath.Join(p.DataDir, "tunnel_"+localPort+".sock")
}
