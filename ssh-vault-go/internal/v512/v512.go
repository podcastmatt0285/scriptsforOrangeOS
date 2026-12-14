// Package v512 is the bash version's "Vault 512" layer, ported unchanged
// for phase 1 so the Go and bash versions can open each other's files:
//
//   - one random 512-bit master per epoch, with layer keys A and B made as
//     SHA-512("master|ORANGEOS-LAYER-A-EP<n>") and likewise for B;
//   - .v512 files: AES-256-CTR under key A, then AES-256-CBC under key B,
//     each in OpenSSL's "Salted__" format with PBKDF2-SHA512 (100,000
//     rounds), base64 on one line under a V512_HEADER line;
//   - the pairing bundle VAULT512_BUNDLE|epoch|master|check.
//
// The design's phase 2 replaces all of this with an authenticated format
// whose key comes from a passphrase; this package then becomes the reader
// for old files. The OpenSSL format is implemented natively, so openssl is
// no longer needed. Files made by the bash gpg fallback are still opened
// through the gpg program.
package v512

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	pbkdfIter  = 100000
	headerTag  = "V512_HEADER"
	bundleTag  = "VAULT512_BUNDLE"
	opensslTag = "Salted__"
)

// Store is the key folder of one device.
type Store struct {
	KeyDir     string
	ArchiveDir string
	DryRun     bool
}

func (s Store) epochFile() string  { return filepath.Join(s.KeyDir, "epoch") }
func (s Store) masterFile() string { return filepath.Join(s.KeyDir, "master_512.key") }
func (s Store) layerA() string     { return filepath.Join(s.KeyDir, "layer_a_512.key") }
func (s Store) layerB() string     { return filepath.Join(s.KeyDir, "layer_b_512.key") }

// SHA512Hex is `sha512sum | awk '{print $1}'` of a string.
func SHA512Hex(s string) string {
	sum := sha512.Sum512([]byte(s))
	return hex.EncodeToString(sum[:])
}

// DeriveLayer is the bash derive_512_subkey.
func DeriveLayer(master, label string) string { return SHA512Hex(master + "|" + label) }

// Epoch returns the current epoch number as text ("0" when there is none).
func (s Store) Epoch() string {
	b, err := os.ReadFile(s.epochFile())
	if err != nil {
		return "0"
	}
	return strings.TrimSpace(string(b))
}

// MasterFP is the first 16 hex digits of the SHA-512 of the master key
// file, or "uninitialized".
func (s Store) MasterFP() string {
	b, err := os.ReadFile(s.masterFile())
	if err != nil {
		return "uninitialized"
	}
	sum := sha512.Sum512(b)
	return hex.EncodeToString(sum[:])[:16]
}

func randomHex64() (string, error) {
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func write600(path, text string) error {
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// writeEpoch writes the epoch, master and both layer keys.
func (s Store) writeEpoch(epoch int, master string) error {
	ep := strconv.Itoa(epoch)
	if err := write600(s.epochFile(), ep+"\n"); err != nil {
		return err
	}
	if err := write600(s.masterFile(), master+"\n"); err != nil {
		return err
	}
	if err := write600(s.layerA(), DeriveLayer(master, "ORANGEOS-LAYER-A-EP"+ep)+"\n"); err != nil {
		return err
	}
	return write600(s.layerB(), DeriveLayer(master, "ORANGEOS-LAYER-B-EP"+ep)+"\n")
}

// Ready reports whether all four key files exist.
func (s Store) Ready() bool {
	for _, f := range []string{s.masterFile(), s.layerA(), s.layerB(), s.epochFile()} {
		if _, err := os.Stat(f); err != nil {
			return false
		}
	}
	return true
}

// Ensure creates epoch 1 when any key file is missing, as the bash
// ensure_triple_512_keys did.
func (s Store) Ensure() error {
	if s.Ready() {
		return nil
	}
	if err := os.MkdirAll(s.KeyDir, 0o700); err != nil {
		return err
	}
	m, err := randomHex64()
	if err != nil {
		return err
	}
	return s.writeEpoch(1, m)
}

// archive copies the current key files (and any extra files) into
// archive/epoch_<current>.
func (s Store) archive(extra ...string) error {
	dir := filepath.Join(s.ArchiveDir, "epoch_"+s.Epoch())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	for _, f := range append([]string{s.masterFile(), s.layerA(), s.layerB()}, extra...) {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		_ = write600(filepath.Join(dir, filepath.Base(f)), string(b))
	}
	return nil
}

func (s Store) master() (string, error) {
	b, err := os.ReadFile(s.masterFile())
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// ExportBundle returns VAULT512_BUNDLE|epoch|master|check.
func (s Store) ExportBundle() (string, error) {
	if err := s.Ensure(); err != nil {
		return "", err
	}
	m, err := s.master()
	if err != nil {
		return "", err
	}
	ep := s.Epoch()
	return fmt.Sprintf("%s|%s|%s|%s", bundleTag, ep, m, SHA512Hex(ep + "|" + m)[:16]), nil
}

var (
	reDigits = regexp.MustCompile(`^[0-9]+$`)
	reHex128 = regexp.MustCompile(`^[0-9a-fA-F]{128}$`)
)

// Bundle errors, worded as the bash version printed them.
var (
	ErrBundleFormat   = errors.New("Invalid Vault 512 Pairing Bundle format.")
	ErrBundleChecksum = errors.New("Bundle checksum mismatch (corrupted or truncated).")
)

// ParsedBundle is a checked pairing bundle.
type ParsedBundle struct {
	Epoch  string
	Master string
	Check  string
}

// ParseBundle checks a pasted bundle. Spaces are ignored, as in bash.
func ParseBundle(raw string) (ParsedBundle, error) {
	raw = strings.Join(strings.Fields(raw), "")
	parts := strings.Split(raw, "|")
	for len(parts) < 4 {
		parts = append(parts, "")
	}
	magic, ep, master, chk := parts[0], parts[1], parts[2], strings.Join(parts[3:], "|")
	// The bash check only looked at the length; the Go version also
	// requires hex so the key files always hold what bash itself writes.
	if magic != bundleTag || !reDigits.MatchString(ep) || !reHex128.MatchString(master) {
		return ParsedBundle{}, ErrBundleFormat
	}
	if chk != SHA512Hex(ep + "|" + master)[:16] {
		return ParsedBundle{}, ErrBundleChecksum
	}
	return ParsedBundle{Epoch: ep, Master: master, Check: chk}, nil
}

// ImportBundle archives the current epoch and installs the bundle's.
func (s Store) ImportBundle(b ParsedBundle) error {
	if _, err := os.Stat(s.masterFile()); err == nil {
		if err := s.archive(); err != nil {
			return err
		}
	}
	ep, err := strconv.Atoi(b.Epoch)
	if err != nil {
		return ErrBundleFormat
	}
	return s.writeEpoch(ep, b.Master)
}

// Scramble archives the current epoch (and the SSH key files given) and
// makes epoch+1 with a fresh master. It returns the old and new epochs.
func (s Store) Scramble(sshFiles ...string) (oldEp, newEp int, err error) {
	if err = s.Ensure(); err != nil {
		return
	}
	oldEp, _ = strconv.Atoi(s.Epoch())
	newEp = oldEp + 1
	if err = s.archive(sshFiles...); err != nil {
		return
	}
	m, err := randomHex64()
	if err != nil {
		return
	}
	err = s.writeEpoch(newEp, m)
	return
}

// layerKeys returns keys A and B for an epoch, from the current key folder
// or from the archive.
func (s Store) layerKeys(epoch string) (a, b string, err error) {
	dir := s.KeyDir
	if epoch != s.Epoch() {
		dir = filepath.Join(s.ArchiveDir, "epoch_"+epoch)
	}
	ab, err1 := os.ReadFile(filepath.Join(dir, "layer_a_512.key"))
	bb, err2 := os.ReadFile(filepath.Join(dir, "layer_b_512.key"))
	if err1 != nil || err2 != nil {
		return "", "", fmt.Errorf("no keys for epoch %s", epoch)
	}
	// openssl -pass fd:3 reads one line; $(cat) dropped the newline.
	return firstLine(ab), firstLine(bb), nil
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimRight(s, "\r")
}

// ---------------------------------------------------------------------------
// OpenSSL "enc -salt -pbkdf2 -iter 100000 -md sha512" streams
// ---------------------------------------------------------------------------

func opensslKeyIV(pass string, salt []byte) (key, iv []byte) {
	kiv, err := pbkdf2.Key(sha512.New, pass, salt, pbkdfIter, 48)
	if err != nil {
		// Only possible for invalid parameters, which are fixed here.
		panic(err)
	}
	return kiv[:32], kiv[32:48]
}

func newSalt() ([]byte, error) {
	salt := make([]byte, 8)
	_, err := rand.Read(salt)
	return salt, err
}

// ctrEncryptReader wraps r as `openssl enc -aes-256-ctr` output.
func ctrEncryptReader(r io.Reader, pass string) (io.Reader, error) {
	salt, err := newSalt()
	if err != nil {
		return nil, err
	}
	key, iv := opensslKeyIV(pass, salt)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	head := append([]byte(opensslTag), salt...)
	return io.MultiReader(bytes.NewReader(head), cipher.StreamReader{S: cipher.NewCTR(blk, iv), R: r}), nil
}

// ctrDecryptReader undoes ctrEncryptReader.
func ctrDecryptReader(r io.Reader, pass string) (io.Reader, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil || string(head[:8]) != opensslTag {
		return nil, errors.New("bad CTR layer header")
	}
	key, iv := opensslKeyIV(pass, head[8:])
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.StreamReader{S: cipher.NewCTR(blk, iv), R: r}, nil
}

// cbcEncryptReader produces `openssl enc -aes-256-cbc` output (PKCS#7).
type cbcEncryptReader struct {
	src  io.Reader
	mode cipher.BlockMode
	out  []byte
	in   []byte
	eof  bool
	head []byte
}

func newCBCEncryptReader(r io.Reader, pass string) (io.Reader, error) {
	salt, err := newSalt()
	if err != nil {
		return nil, err
	}
	key, iv := opensslKeyIV(pass, salt)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &cbcEncryptReader{src: r, mode: cipher.NewCBCEncrypter(blk, iv), head: append([]byte(opensslTag), salt...)}, nil
}

func (c *cbcEncryptReader) Read(p []byte) (int, error) {
	if len(c.head) > 0 {
		n := copy(p, c.head)
		c.head = c.head[n:]
		return n, nil
	}
	for len(c.out) == 0 {
		if c.eof {
			return 0, io.EOF
		}
		buf := make([]byte, 32*1024)
		n, err := c.src.Read(buf)
		c.in = append(c.in, buf[:n]...)
		if err == io.EOF {
			c.eof = true
			pad := aes.BlockSize - len(c.in)%aes.BlockSize
			c.in = append(c.in, bytes.Repeat([]byte{byte(pad)}, pad)...)
		} else if err != nil {
			return 0, err
		}
		full := len(c.in) / aes.BlockSize * aes.BlockSize
		if full > 0 {
			c.out = make([]byte, full)
			c.mode.CryptBlocks(c.out, c.in[:full])
			c.in = append([]byte(nil), c.in[full:]...)
		}
	}
	n := copy(p, c.out)
	c.out = c.out[n:]
	return n, nil
}

// cbcDecryptReader undoes cbcEncryptReader, checking the padding.
type cbcDecryptReader struct {
	src  io.Reader
	mode cipher.BlockMode
	in   []byte
	out  []byte
	hold []byte // last decrypted block, kept until EOF for unpadding
	eof  bool
}

func newCBCDecryptReader(r io.Reader, pass string) (io.Reader, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(r, head); err != nil || string(head[:8]) != opensslTag {
		return nil, errors.New("bad CBC layer header")
	}
	key, iv := opensslKeyIV(pass, head[8:])
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return &cbcDecryptReader{src: r, mode: cipher.NewCBCDecrypter(blk, iv)}, nil
}

func (c *cbcDecryptReader) Read(p []byte) (int, error) {
	for len(c.out) == 0 {
		if c.eof {
			return 0, io.EOF
		}
		buf := make([]byte, 32*1024)
		n, err := c.src.Read(buf)
		c.in = append(c.in, buf[:n]...)
		if err != nil && err != io.EOF {
			return 0, err
		}
		full := len(c.in) / aes.BlockSize * aes.BlockSize
		if full > 0 {
			dec := make([]byte, full)
			c.mode.CryptBlocks(dec, c.in[:full])
			c.in = append([]byte(nil), c.in[full:]...)
			c.out = append(c.hold, dec[:full-aes.BlockSize]...)
			c.hold = append([]byte(nil), dec[full-aes.BlockSize:]...)
		}
		if err == io.EOF {
			c.eof = true
			if len(c.in) != 0 || len(c.hold) != aes.BlockSize {
				return 0, errors.New("bad CBC length")
			}
			pad := int(c.hold[aes.BlockSize-1])
			if pad < 1 || pad > aes.BlockSize {
				return 0, errors.New("bad CBC padding")
			}
			for _, b := range c.hold[aes.BlockSize-pad:] {
				if int(b) != pad {
					return 0, errors.New("bad CBC padding")
				}
			}
			c.out = append(c.out, c.hold[:aes.BlockSize-pad]...)
			c.hold = nil
		}
	}
	n := copy(p, c.out)
	c.out = c.out[n:]
	return n, nil
}

// ---------------------------------------------------------------------------
// .v512 files
// ---------------------------------------------------------------------------

// Header is the first line of a .v512 file.
type Header struct {
	Epoch  string
	Engine string // "openssl" or "gpg"
	SHA    string // SHA-512 of the original file
	Seal   string // SHA-512 of "epoch|sha|payload"
}

func fileSHA512(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Encrypt seals infile into outfile exactly as the bash openssl engine did.
func (s Store) Encrypt(infile, outfile string) error {
	fi, err := os.Stat(infile)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", infile)
	}
	if err := s.Ensure(); err != nil {
		return err
	}
	ep := s.Epoch()
	keyA, keyB, err := s.layerKeys(ep)
	if err != nil {
		return err
	}
	plainSHA, err := fileSHA512(infile)
	if err != nil {
		return err
	}
	if s.DryRun {
		return nil
	}
	in, err := os.Open(infile)
	if err != nil {
		return err
	}
	defer in.Close()
	l1, err := ctrEncryptReader(in, keyA)
	if err != nil {
		return err
	}
	l2, err := newCBCEncryptReader(l1, keyB)
	if err != nil {
		return err
	}

	dir := filepath.Dir(outfile)
	tmp, err := os.CreateTemp(dir, ".v512-payload-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	seal := sha512.New()
	io.WriteString(seal, ep+"|"+plainSHA+"|")
	enc := base64.NewEncoder(base64.StdEncoding, io.MultiWriter(tmp, seal))
	if _, err := io.Copy(enc, l2); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}

	out, err := os.CreateTemp(dir, ".v512-out-*")
	if err != nil {
		return err
	}
	outName := out.Name()
	defer os.Remove(outName)
	w := bufio.NewWriter(out)
	fmt.Fprintf(w, "%s|%s|openssl|%s|%s\n", headerTag, ep, plainSHA, hex.EncodeToString(seal.Sum(nil)))
	if _, err := io.Copy(w, tmp); err != nil {
		out.Close()
		return err
	}
	w.WriteString("\n")
	if err := w.Flush(); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	_ = os.Chmod(outName, 0o644)
	return os.Rename(outName, outfile)
}

// ReadHeader reads and checks the first line of a .v512 file.
func ReadHeader(path string) (Header, error) {
	f, err := os.Open(path)
	if err != nil {
		return Header{}, err
	}
	defer f.Close()
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil && line == "" {
		return Header{}, errors.New("empty file")
	}
	parts := strings.Split(strings.TrimRight(line, "\r\n"), "|")
	if len(parts) != 5 || parts[0] != headerTag || !reDigits.MatchString(parts[1]) {
		return Header{}, errors.New("not a .v512 file")
	}
	return Header{Epoch: parts[1], Engine: parts[2], SHA: parts[3], Seal: parts[4]}, nil
}

// payloadReader returns the base64 payload (every line after the header)
// with newlines removed.
func payloadReader(path string) (io.ReadCloser, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(f)
	if _, err := br.ReadString('\n'); err != nil {
		f.Close()
		return nil, errors.New("no payload")
	}
	return struct {
		io.Reader
		io.Closer
	}{&stripNewlines{r: br}, f}, nil
}

type stripNewlines struct{ r io.Reader }

func (s *stripNewlines) Read(p []byte) (int, error) {
	for {
		n, err := s.r.Read(p)
		j := 0
		for _, b := range p[:n] {
			if b != '\n' && b != '\r' {
				p[j] = b
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

// Decrypt opens a .v512 file into outfile. It checks the seal before
// decrypting and the original file's SHA-512 after, as bash did. On any
// failure nothing is left at outfile.
func (s Store) Decrypt(infile, outfile string) error {
	h, err := ReadHeader(infile)
	if err != nil {
		return err
	}
	pr, err := payloadReader(infile)
	if err != nil {
		return err
	}
	seal := sha512.New()
	io.WriteString(seal, h.Epoch+"|"+h.SHA+"|")
	_, err = io.Copy(seal, pr)
	pr.Close()
	if err != nil {
		return err
	}
	if hex.EncodeToString(seal.Sum(nil)) != h.Seal {
		return errors.New("seal mismatch")
	}
	keyA, keyB, err := s.layerKeys(h.Epoch)
	if err != nil {
		return err
	}

	dir := filepath.Dir(outfile)
	out, err := os.CreateTemp(dir, ".v512-dec-*")
	if err != nil {
		return err
	}
	outName := out.Name()
	defer os.Remove(outName)

	switch h.Engine {
	case "openssl":
		err = decryptOpenSSL(infile, keyA, keyB, out)
	case "gpg":
		err = decryptGPG(infile, keyA, keyB, out)
	default:
		err = fmt.Errorf("unknown engine %q", h.Engine)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	got, err := fileSHA512(outName)
	if err != nil {
		return err
	}
	if got != h.SHA {
		return errors.New("content check failed")
	}
	_ = os.Chmod(outName, 0o644)
	return os.Rename(outName, outfile)
}

func decryptOpenSSL(infile, keyA, keyB string, out io.Writer) error {
	pr, err := payloadReader(infile)
	if err != nil {
		return err
	}
	defer pr.Close()
	b64 := base64.NewDecoder(base64.StdEncoding, pr)
	l2, err := newCBCDecryptReader(b64, keyB)
	if err != nil {
		return err
	}
	l1, err := ctrDecryptReader(l2, keyA)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, l1)
	return err
}

// decryptGPG runs gpg twice, as the bash gpg engine did, passing each key
// on a pipe (never on the command line).
func decryptGPG(infile, keyA, keyB string, out io.Writer) error {
	if _, err := exec.LookPath("gpg"); err != nil {
		return errors.New("this file was made with gpg; install gpg to open it")
	}
	work, err := os.MkdirTemp("", "v512-gpg-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	enc := filepath.Join(work, "outer")
	mid := filepath.Join(work, "inner")
	fin := filepath.Join(work, "plain")
	pr, err := payloadReader(infile)
	if err != nil {
		return err
	}
	ef, err := os.OpenFile(enc, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		pr.Close()
		return err
	}
	_, err = io.Copy(ef, base64.NewDecoder(base64.StdEncoding, pr))
	pr.Close()
	ef.Close()
	if err != nil {
		return err
	}
	if err := gpgDecrypt(enc, mid, keyB); err != nil {
		return err
	}
	if err := gpgDecrypt(mid, fin, keyA); err != nil {
		return err
	}
	f, err := os.Open(fin)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(out, f)
	return err
}

func gpgDecrypt(in, out, pass string) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	cmd := exec.Command("gpg", "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback",
		"--passphrase-fd", "3", "--decrypt", "-o", out, in)
	cmd.ExtraFiles = []*os.File{r}
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return err
	}
	r.Close()
	io.WriteString(w, pass+"\n")
	w.Close()
	if err := cmd.Wait(); err != nil {
		return errors.New("gpg could not open this layer")
	}
	return nil
}
