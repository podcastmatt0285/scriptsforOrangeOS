package core

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/vault"
)

// MigrateOptions are the choices "Migrate my vault" asks about.
type MigrateOptions struct {
	// DeleteTOTP overwrites and deletes the old startup TOTP secret instead
	// of moving it into the backup folder. TOTP is no longer used.
	DeleteTOTP bool
}

// MigrateReport says what was moved into the new vault.
type MigrateReport struct {
	Peers        int
	PGPasswords  int
	LegacyEpochs int
	SSHKey       bool
	LogLines     int
	ReportLines  int
	TOTPDeleted  bool
	Moved        []string // old files now under the backup folders
	BackupConfig string
	BackupData   string
}

// Migrate builds a new Door 1 vault from the bash version's files, then
// moves those files into the .bash-backup folders beside the originals.
// known_hosts and blocked_ips.conf stay where they are (both versions use
// them unchanged). Old pairings are not carried over.
func (e *Env) Migrate(pass []byte, opt MigrateOptions) (MigrateReport, error) {
	var r MigrateReport
	p := e.P
	if e.HasVault() {
		return r, errors.New("a vault already exists")
	}
	if !p.LegacyExists() {
		return r, errors.New("no files from the bash version were found")
	}
	if e.DryRun {
		return r, errors.New("dry run: nothing is migrated")
	}

	s := config.Load(p.LegacyProfile, p.LegacyHostConf)
	s.IdleLockMinutes = config.Defaults().IdleLockMinutes
	data := vault.Data{Settings: s, PGPasswords: map[string]string{}}
	for _, peer := range config.LoadPeers(p.LegacyPeers) {
		peer = config.CleanPeer(peer.Upgrade(s.PGUser, s.PGName))
		peer.Legacy = false
		if !config.HasPeer(data.Peers, peer) {
			data.Peers = append(data.Peers, peer)
		}
	}
	r.Peers = len(data.Peers)
	for _, pe := range config.ParsePgpass(p.LegacyPgpass) {
		data.PGPasswords[vault.PGPasswordKey(pe.Host, pe.Port, pe.DB, pe.User)] = pe.Password
	}
	r.PGPasswords = len(data.PGPasswords)
	if cur, eps, err := v512.ReadBashKeys(p.LegacyKeyDir); err == nil && len(eps) > 0 {
		data.Legacy = &vault.LegacyKeys{Epochs: eps, Current: cur}
		r.LegacyEpochs = len(eps)
	}
	keyPath := filepath.Join(p.LegacyKeyDir, "id_ed25519")
	if priv, err := os.ReadFile(keyPath); err == nil && strings.Contains(string(priv), "PRIVATE KEY") {
		if pub, err := os.ReadFile(keyPath + ".pub"); err == nil {
			data.SSHKey = string(priv)
			data.SSHPub = strings.TrimSpace(string(pub))
			if f := strings.Fields(data.SSHPub); len(f) >= 3 {
				data.SSHComment = strings.Join(f[2:], " ")
			}
			r.SSHKey = true
		}
	}

	v, err := vault.Create(p.Vault, pass, data)
	if err != nil {
		return r, err
	}
	if err := e.open(v); err != nil {
		e.Lock()
		_ = os.Remove(p.Vault)
		return r, err
	}
	if n, err := e.Log.ImportPlain(p.LegacySecLog); err == nil {
		r.LogLines = n
	}
	if n, err := e.Reports.ImportPlain(p.LegacyReportLog); err == nil {
		r.ReportLines = n
	}
	e.Profile.Username, e.Profile.Device = e.S.Username, e.S.Device
	e.Profile.Theme, e.Profile.Glyphs = e.S.Theme, e.S.FontStyle
	_ = e.Profile.Save(p.Profile)

	if opt.DeleteTOTP {
		if err := shred(p.LegacyTOTP); err == nil {
			r.TOTPDeleted = true
		}
	}
	r.BackupConfig, r.BackupData = p.BackupConfigDir, p.BackupDataDir
	move := func(src, dstDir string) error {
		if _, err := os.Lstat(src); err != nil {
			return nil
		}
		if err := os.MkdirAll(dstDir, 0o700); err != nil {
			return err
		}
		dst := filepath.Join(dstDir, filepath.Base(src))
		if _, err := os.Lstat(dst); err == nil {
			dst += ".1"
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
		r.Moved = append(r.Moved, dst)
		return nil
	}
	var moveErr error
	for _, f := range []string{p.LegacyProfile, p.LegacyHostConf, p.LegacyPeers, p.LegacyPgpass, p.LegacyTOTP, p.LegacyKeyDir} {
		if err := move(f, p.BackupConfigDir); err != nil && moveErr == nil {
			moveErr = err
		}
	}
	for _, f := range []string{p.LegacySecLog, p.LegacyReportLog} {
		if err := move(f, p.BackupDataDir); err != nil && moveErr == nil {
			moveErr = err
		}
	}
	e.Security("AUTH", fmt.Sprintf("Migrated the bash vault: %d host profiles, %d Postgres passwords, %d old .v512 key sets", r.Peers, r.PGPasswords, r.LegacyEpochs))
	if moveErr != nil {
		return r, fmt.Errorf("vault created, but some old files could not be moved: %w", moveErr)
	}
	return r, nil
}

// shred overwrites a small file with zeros and removes it.
func shred(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().IsRegular() && fi.Size() < 1<<20 {
		_ = os.WriteFile(path, make([]byte, fi.Size()), 0o600)
	}
	return os.Remove(path)
}
