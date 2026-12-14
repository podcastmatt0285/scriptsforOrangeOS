// Package paths holds every file and folder location ssh-vault uses.
//
// Phase 1 of the Go version keeps the bash version's layout exactly, so the
// two can run side by side on the same files: XDG config and data folders,
// folders mode 700 and files mode 600.
package paths

import (
	"os"
	"path/filepath"
)

// Paths is the set of locations for one user.
type Paths struct {
	ConfigDir  string // ~/.config/ssh-vault
	DataDir    string // ~/.local/share/ssh-vault
	KeyDir     string // ~/.config/ssh-vault/keys
	ArchiveDir string // ~/.config/ssh-vault/keys/archive
	Downloads  string // ~/.local/share/ssh-vault/downloads

	HostConf    string // PG_URL="..."
	ProfileConf string // APP_*="..." and PG_DB_*="..."
	SavedPeers  string // label|target|sshport|pgport|localport|dbuser|dbname
	KnownHosts  string // pinned host keys for ssh
	BlockedIPs  string // local IP blocklist
	Pgpass      string // libpq password file
	SecurityLog string
	ReportLog   string
	TOTPSecret  string

	EpochFile string
	MasterKey string
	LayerAKey string
	LayerBKey string
	SSHKey    string // keys/id_ed25519
	SSHPubKey string // keys/id_ed25519.pub
}

// Default returns the paths for the current user, honouring XDG variables
// the same way the bash version did.
func Default() Paths {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(home, ".config")
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		data = filepath.Join(home, ".local", "share")
	}
	return New(filepath.Join(cfg, "ssh-vault"), filepath.Join(data, "ssh-vault"))
}

// New builds the paths under the given config and data folders.
func New(configDir, dataDir string) Paths {
	keyDir := filepath.Join(configDir, "keys")
	return Paths{
		ConfigDir:  configDir,
		DataDir:    dataDir,
		KeyDir:     keyDir,
		ArchiveDir: filepath.Join(keyDir, "archive"),
		Downloads:  filepath.Join(dataDir, "downloads"),

		HostConf:    filepath.Join(configDir, "host.conf"),
		ProfileConf: filepath.Join(configDir, "profile.conf"),
		SavedPeers:  filepath.Join(configDir, "saved_peers.db"),
		KnownHosts:  filepath.Join(configDir, "known_hosts"),
		BlockedIPs:  filepath.Join(configDir, "blocked_ips.conf"),
		Pgpass:      filepath.Join(configDir, "pgpass"),
		SecurityLog: filepath.Join(dataDir, "security.log"),
		ReportLog:   filepath.Join(dataDir, "incident_reports.log"),
		TOTPSecret:  filepath.Join(configDir, "totp.secret"),

		EpochFile: filepath.Join(keyDir, "epoch"),
		MasterKey: filepath.Join(keyDir, "master_512.key"),
		LayerAKey: filepath.Join(keyDir, "layer_a_512.key"),
		LayerBKey: filepath.Join(keyDir, "layer_b_512.key"),
		SSHKey:    filepath.Join(keyDir, "id_ed25519"),
		SSHPubKey: filepath.Join(keyDir, "id_ed25519.pub"),
	}
}

// Ensure creates the folders (mode 700) and the always-present files
// (mode 600), as the bash version did at every start.
func (p Paths) Ensure() error {
	for _, d := range []string{p.ConfigDir, p.DataDir, p.KeyDir, p.ArchiveDir, p.Downloads} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	for _, d := range []string{p.ConfigDir, p.DataDir, p.KeyDir, p.ArchiveDir} {
		_ = os.Chmod(d, 0o700)
	}
	for _, f := range []string{p.KnownHosts, p.BlockedIPs, p.SecurityLog, p.ReportLog, p.SavedPeers, p.Pgpass} {
		fh, err := os.OpenFile(f, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_ = fh.Close()
		_ = os.Chmod(f, 0o600)
	}
	return nil
}

// TunnelSock is the ControlMaster socket path for a local tunnel port.
func (p Paths) TunnelSock(localPort string) string {
	return filepath.Join(p.DataDir, "tunnel_"+localPort+".sock")
}

// EpochArchive is the folder holding an archived epoch's key files.
func (p Paths) EpochArchive(epoch string) string {
	return filepath.Join(p.ArchiveDir, "epoch_"+epoch)
}
