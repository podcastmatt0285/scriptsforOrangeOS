package v512

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Format 2 layout:
//
//	magic    8 bytes  "SSHV512" 0x02
//	time     4 bytes  Argon2id passes
//	memory   4 bytes  Argon2id memory in KiB
//	threads  1 byte   Argon2id lanes
//	salt    16 bytes
//	prefix  15 bytes  nonce prefix
//	chunks            each up to 64 KiB of plaintext plus a 16-byte tag
//
// Chunk i is sealed with nonce prefix || i (8 bytes) || last (1 byte), and
// the whole header as additional data, so chunks can't be dropped, moved,
// cut off or carried to another file.
var magicV2 = []byte("SSHV512\x02")

const (
	v2Time       = 3
	v2Memory     = 64 * 1024
	v2Threads    = 4
	v2SaltLen    = 16
	v2PrefixLen  = 15
	v2HeaderLen  = 8 + 4 + 4 + 1 + v2SaltLen + v2PrefixLen
	v2Chunk      = 64 * 1024
	MinSealPass  = 8
	maxV2Memory  = 512 * 1024 // 512 MiB, protects low-RAM kiosks against OOM DoS
	maxV2Time    = 64
	tagOverhead  = chacha20poly1305.Overhead
	chunkSealLen = v2Chunk + tagOverhead
)

// Errors from Open.
var (
	ErrWrongPass = errors.New("wrong passphrase, or the file was changed")
	ErrNotV512   = errors.New("not a .v512 file")
)

// Format reports 2 for a new file, 1 for a bash-era file, 0 for neither.
func Format(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	head := make([]byte, len(headerTag)+1)
	n, _ := io.ReadFull(f, head)
	head = head[:n]
	switch {
	case bytes.HasPrefix(head, magicV2):
		return 2
	case bytes.HasPrefix(head, []byte(headerTag+"|")):
		return 1
	}
	return 0
}

func nonceFor(prefix []byte, i uint64, last bool) []byte {
	n := make([]byte, chacha20poly1305.NonceSizeX)
	copy(n, prefix)
	binary.BigEndian.PutUint64(n[v2PrefixLen:], i)
	if last {
		n[len(n)-1] = 1
	}
	return n
}

// Seal writes infile to outfile in format 2 under pass. outfile appears
// only when it is complete.
func Seal(infile, outfile string, pass []byte) (err error) {
	if len(pass) < MinSealPass {
		return fmt.Errorf("the passphrase needs at least %d characters", MinSealPass)
	}
	in, err := os.Open(infile)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", infile)
	}

	hdr := make([]byte, 0, v2HeaderLen)
	hdr = append(hdr, magicV2...)
	hdr = binary.BigEndian.AppendUint32(hdr, v2Time)
	hdr = binary.BigEndian.AppendUint32(hdr, v2Memory)
	hdr = append(hdr, v2Threads)
	rnd := make([]byte, v2SaltLen+v2PrefixLen)
	if _, err := rand.Read(rnd); err != nil {
		return err
	}
	hdr = append(hdr, rnd...)
	salt, prefix := rnd[:v2SaltLen], rnd[v2SaltLen:]

	key := argon2.IDKey(pass, salt, v2Time, v2Memory, v2Threads, chacha20poly1305.KeySize)
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(outfile), ".v512-seal-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	w := bufio.NewWriter(tmp)
	if _, err = w.Write(hdr); err != nil {
		return err
	}
	r := bufio.NewReaderSize(in, v2Chunk+1)
	buf := make([]byte, v2Chunk)
	defer wipe(buf)
	out := make([]byte, 0, chunkSealLen)
	for i := uint64(0); ; i++ {
		n, rerr := io.ReadFull(r, buf)
		if rerr != nil && rerr != io.ErrUnexpectedEOF && rerr != io.EOF {
			return rerr
		}
		last := rerr != nil
		if !last {
			if _, perr := r.Peek(1); perr == io.EOF {
				last = true
			}
		}
		out = aead.Seal(out[:0], nonceFor(prefix, i, last), buf[:n], hdr)
		if _, err = w.Write(out); err != nil {
			return err
		}
		if last {
			break
		}
	}
	if err = w.Flush(); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0o600)
	return os.Rename(tmpName, outfile)
}

// Open writes a format 2 file's contents to outfile. On any failure
// nothing is left at outfile.
func Open(infile, outfile string, pass []byte) (err error) {
	in, err := os.Open(infile)
	if err != nil {
		return err
	}
	defer in.Close()
	r := bufio.NewReaderSize(in, chunkSealLen+1)
	hdr := make([]byte, v2HeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil || !bytes.Equal(hdr[:8], magicV2) {
		return ErrNotV512
	}
	t := binary.BigEndian.Uint32(hdr[8:12])
	m := binary.BigEndian.Uint32(hdr[12:16])
	p := hdr[16]
	if t == 0 || t > maxV2Time || m < 8*1024 || m > maxV2Memory || p == 0 {
		return ErrNotV512
	}
	salt := hdr[17 : 17+v2SaltLen]
	prefix := hdr[17+v2SaltLen:]
	key := argon2.IDKey(pass, salt, t, m, p, chacha20poly1305.KeySize)
	defer wipe(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(outfile), ".v512-open-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	_ = tmp.Chmod(0o600)
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	w := bufio.NewWriter(tmp)
	buf := make([]byte, chunkSealLen)
	plain := make([]byte, 0, v2Chunk)
	defer func() { wipe(plain[:cap(plain)]) }()
	for i := uint64(0); ; i++ {
		n, rerr := io.ReadFull(r, buf)
		if rerr != nil && rerr != io.ErrUnexpectedEOF {
			if rerr == io.EOF {
				return ErrWrongPass // cut off before the last chunk
			}
			return rerr
		}
		last := rerr == io.ErrUnexpectedEOF
		if !last {
			if _, perr := r.Peek(1); perr == io.EOF {
				last = true
			}
		}
		plain, err = aead.Open(plain[:0], nonceFor(prefix, i, last), buf[:n], hdr)
		if err != nil {
			return ErrWrongPass
		}
		if _, err = w.Write(plain); err != nil {
			return err
		}
		if last {
			break
		}
	}
	if err = w.Flush(); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, outfile)
}

// OpenAny opens either format: format 2 with pass, format 1 with the old
// keys (pass is then not needed).
func OpenAny(infile, outfile string, pass []byte, keys LegacyKeys) error {
	switch Format(infile) {
	case 2:
		return Open(infile, outfile, pass)
	case 1:
		if keys == nil {
			return ErrNoLegacyKey
		}
		return OpenLegacy(infile, outfile, keys)
	}
	return ErrNotV512
}

// Reseal rewrites a format 1 file in format 2 under pass. The old file is
// kept beside it with ".old" added, until the user deletes it. It returns
// the old copy's path.
func Reseal(path string, keys LegacyKeys, pass []byte) (string, error) {
	if Format(path) != 1 {
		return "", errors.New("not an old-format .v512 file")
	}
	dir := filepath.Dir(path)
	work, err := os.MkdirTemp(dir, ".v512-reseal-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	plain := filepath.Join(work, "plain")
	if err := OpenLegacy(path, plain, keys); err != nil {
		return "", err
	}
	sealed := filepath.Join(work, "sealed")
	err = Seal(plain, sealed, pass)
	if fi, serr := os.Stat(plain); serr == nil {
		_ = os.WriteFile(plain, make([]byte, min(fi.Size(), 1<<20)), 0o600)
	}
	if err != nil {
		return "", err
	}
	old := path + ".old"
	if _, err := os.Stat(old); err == nil {
		return "", fmt.Errorf("%s already exists; delete or move it first", filepath.Base(old))
	}
	if err := os.Rename(path, old); err != nil {
		return "", err
	}
	if err := os.Rename(sealed, path); err != nil {
		_ = os.Rename(old, path)
		return "", err
	}
	return old, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
