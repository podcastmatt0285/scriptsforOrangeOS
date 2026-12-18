// Package vault is Door 1: the passphrase-locked file that holds this
// device's settings, address book, classic-mode SSH key and other private
// data. The passphrase is stretched with Argon2id; the file is sealed with
// XChaCha20-Poly1305. No session key is ever written here.
package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/config"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/v512"
)

// Argon2id settings for new vaults. Stored in the file header so they can be
// raised later without breaking old files.
const (
	DefaultTime    = 3
	DefaultMemory  = 64 * 1024  // KiB = 64 MiB
	MaxMemory      = 512 * 1024 // KiB = 512 MiB (guards low-RAM kiosks against OOM DoS)
	DefaultThreads = 4
	saltLen        = 16
	keyLen         = 32
	MinPassphrase  = 8
)

var magic = []byte("SSHVAULT1\n")

// ErrWrongPassphrase is returned when the vault does not open.
var ErrWrongPassphrase = errors.New("wrong passphrase")

// ErrNoVault is returned when no vault file exists yet.
var ErrNoVault = errors.New("no vault yet")

// LegacyKeys are the bash-era 512 keys (layers A and B of each epoch), kept
// only so old .v512 files can still be opened. They are never used for any
// door.
type LegacyKeys struct {
	Epochs map[int]v512.LegacyEpoch `json:"epochs"`
	// Current is the epoch that was active when migrated.
	Current int `json:"current"`
}

// Lookup returns the old-file key finder, or nil when there are none.
func (l *LegacyKeys) Lookup() v512.LegacyKeys {
	if l == nil || len(l.Epochs) == 0 {
		return nil
	}
	return func(epoch string) (v512.LegacyEpoch, bool) {
		n, err := strconv.Atoi(epoch)
		if err != nil {
			return v512.LegacyEpoch{}, false
		}
		k, ok := l.Epochs[n]
		return k, ok
	}
}

// Data is everything inside the vault.
type Data struct {
	Version     int               `json:"version"`
	Settings    config.Settings   `json:"settings"`
	Peers       []config.Peer     `json:"peers"`
	SSHKey      string            `json:"ssh_key"`      // OpenSSH private key PEM (classic mode)
	SSHPub      string            `json:"ssh_pub"`      // authorized_keys line
	SSHComment  string            `json:"ssh_comment"`  // key comment
	PGPasswords map[string]string `json:"pg_passwords"` // "host:port:db:user" -> password
	Legacy      *LegacyKeys       `json:"legacy,omitempty"`
	Created     time.Time         `json:"created"`
	LastUnlock  time.Time         `json:"last_unlock"`
}

type header struct {
	Time    uint32
	Memory  uint32
	Threads uint8
	Salt    [saltLen]byte
	Nonce   [chacha20poly1305.NonceSizeX]byte
}

const headerLen = 4 + 4 + 1 + saltLen + chacha20poly1305.NonceSizeX

func (h *header) marshal() []byte {
	b := make([]byte, 0, len(magic)+headerLen)
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint32(b, h.Time)
	b = binary.BigEndian.AppendUint32(b, h.Memory)
	b = append(b, h.Threads)
	b = append(b, h.Salt[:]...)
	b = append(b, h.Nonce[:]...)
	return b
}

func parseHeader(b []byte) (*header, []byte, error) {
	if len(b) < len(magic)+headerLen || !bytes.Equal(b[:len(magic)], magic) {
		return nil, nil, errors.New("vault file is damaged or not an ssh-vault file")
	}
	p := b[len(magic):]
	h := &header{}
	h.Time = binary.BigEndian.Uint32(p[0:4])
	h.Memory = binary.BigEndian.Uint32(p[4:8])
	h.Threads = p[8]
	copy(h.Salt[:], p[9:9+saltLen])
	copy(h.Nonce[:], p[9+saltLen:headerLen])
	if h.Time == 0 || h.Time > 64 || h.Memory < 8*1024 || h.Memory > MaxMemory || h.Threads == 0 {
		return nil, nil, errors.New("vault file has impossible settings")
	}
	return h, b[len(magic)+headerLen:], nil
}

// Vault is an open (unlocked) or closed vault.
type Vault struct {
	mu   sync.Mutex
	path string
	key  []byte // nil while locked
	hdr  *header
	Data Data
}

// Exists reports whether a vault file is present.
func Exists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Size() > 0
}

func deriveKey(pass []byte, h *header) []byte {
	return argon2.IDKey(pass, h.Salt[:], h.Time, h.Memory, h.Threads, keyLen)
}

// Create makes a new vault with the given passphrase and data.
func Create(path string, pass []byte, data Data) (*Vault, error) {
	if len(pass) < MinPassphrase {
		return nil, fmt.Errorf("passphrase must be at least %d characters", MinPassphrase)
	}
	h := &header{Time: DefaultTime, Memory: DefaultMemory, Threads: DefaultThreads}
	if _, err := rand.Read(h.Salt[:]); err != nil {
		return nil, err
	}
	v := &Vault{path: path, hdr: h, Data: data}
	v.Data.Version = 1
	if v.Data.Created.IsZero() {
		v.Data.Created = time.Now()
	}
	if v.Data.PGPasswords == nil {
		v.Data.PGPasswords = map[string]string{}
	}
	v.Data.Settings.Normalize()
	v.key = deriveKey(pass, h)
	if err := v.saveLocked(); err != nil {
		v.Lock()
		return nil, err
	}
	return v, nil
}

// Open unlocks the vault at path with the passphrase.
func Open(path string, pass []byte) (*Vault, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoVault
		}
		return nil, err
	}
	h, ct, err := parseHeader(raw)
	if err != nil {
		return nil, err
	}
	key := deriveKey(pass, h)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		wipe(key)
		return nil, err
	}
	pt, err := aead.Open(nil, h.Nonce[:], ct, raw[:len(magic)+headerLen])
	if err != nil {
		wipe(key)
		return nil, ErrWrongPassphrase
	}
	v := &Vault{path: path, hdr: h, key: key}
	if err := json.Unmarshal(pt, &v.Data); err != nil {
		wipe(pt)
		v.Lock()
		return nil, fmt.Errorf("vault contents unreadable: %w", err)
	}
	wipe(pt)
	if v.Data.PGPasswords == nil {
		v.Data.PGPasswords = map[string]string{}
	}
	v.Data.Settings.Normalize()
	return v, nil
}

// Unlocked reports whether the key is in memory.
func (v *Vault) Unlocked() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.key != nil
}

// Save writes the vault back to disk under the same passphrase.
func (v *Vault) Save() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.saveLocked()
}

func (v *Vault) saveLocked() error {
	if v.key == nil {
		return errors.New("vault is locked")
	}
	if _, err := rand.Read(v.hdr.Nonce[:]); err != nil {
		return err
	}
	pt, err := json.Marshal(&v.Data)
	if err != nil {
		return err
	}
	aead, err := chacha20poly1305.NewX(v.key)
	if err != nil {
		return err
	}
	hb := v.hdr.marshal()
	out := aead.Seal(append([]byte{}, hb...), v.hdr.Nonce[:], pt, hb)
	wipe(pt)
	return writeAtomic(v.path, out)
}

// ChangePassphrase re-locks the vault under a new passphrase (new salt).
func (v *Vault) ChangePassphrase(oldPass, newPass []byte) error {
	if len(newPass) < MinPassphrase {
		return fmt.Errorf("passphrase must be at least %d characters", MinPassphrase)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return errors.New("vault is locked")
	}
	check := deriveKey(oldPass, v.hdr)
	ok := subtle.ConstantTimeCompare(check, v.key) == 1
	wipe(check)
	if !ok {
		return ErrWrongPassphrase
	}
	nh := &header{Time: DefaultTime, Memory: DefaultMemory, Threads: DefaultThreads}
	if _, err := rand.Read(nh.Salt[:]); err != nil {
		return err
	}
	oldKey, oldHdr := v.key, v.hdr
	v.key = deriveKey(newPass, nh)
	v.hdr = nh
	if err := v.saveLocked(); err != nil {
		wipe(v.key)
		v.key, v.hdr = oldKey, oldHdr
		return err
	}
	wipe(oldKey)
	return nil
}

// SubKey derives a separate 32-byte key from the vault key for a named
// purpose (for example the sealed security log). Returns nil while locked.
func (v *Vault) SubKey(purpose string) []byte {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return nil
	}
	out := make([]byte, 32)
	r := hkdf.New(sha512.New, v.key, nil, []byte("ssh-vault/v1/"+purpose))
	if _, err := r.Read(out); err != nil {
		return nil
	}
	return out
}

// Lock wipes the key from memory. Data stays readable in the struct until
// the caller drops it, so callers should drop the *Vault after Lock.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	wipe(v.key)
	v.key = nil
	v.Data.SSHKey = ""
	for k := range v.Data.PGPasswords {
		delete(v.Data.PGPasswords, k)
	}
	v.Data.Legacy = nil
}

// PGPasswordKey builds the lookup key for a stored Postgres password.
func PGPasswordKey(host, port, db, user string) string {
	return host + ":" + port + ":" + db + ":" + user
}

// PGPassword finds a stored password, accepting "*" for the port as the bash
// pgpass entries did.
func (d *Data) PGPassword(host, port, db, user string) string {
	if p, ok := d.PGPasswords[PGPasswordKey(host, port, db, user)]; ok {
		return p
	}
	if p, ok := d.PGPasswords[PGPasswordKey(host, "*", db, user)]; ok {
		return p
	}
	return ""
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Wipe zeroes a byte slice (exported for callers holding passphrases).
func Wipe(b []byte) { wipe(b) }

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vault-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_ = tmp.Chmod(0o600)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

// WriteFileAtomic writes a file with mode 600 by renaming a temp file.
func WriteFileAtomic(path string, data []byte) error { return writeAtomic(path, data) }
