// Package v512 seals files as .v512.
//
// New files (from phase 2) use format 2: XChaCha20-Poly1305 in 64 KiB
// chunks (the STREAM construction, so a cut-off or reordered file is
// caught), with a key stretched from a passphrase by Argon2id and a random
// salt. Nothing about the original file is in the header.
//
// Files made by the bash version (format 1) still open, given the old
// layer keys kept in the vault by Migrate my vault:
//
//   - layer keys A and B per epoch, SHA-512("master|ORANGEOS-LAYER-A-EP<n>")
//     and likewise for B;
//   - AES-256-CTR under key A, then AES-256-CBC under key B, each in
//     OpenSSL's "Salted__" format with PBKDF2-SHA512 (100,000 rounds),
//     base64 under a V512_HEADER line.
//
// The OpenSSL format is implemented natively. Files made by the bash gpg
// fallback are still opened through the gpg program.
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
	opensslTag = "Salted__"
)

// ErrNoLegacyKey means an old file's epoch key isn't in the vault.
var ErrNoLegacyKey = errors.New("this old .v512 file needs a Vault 512 key this device doesn't have")

// LegacyEpoch is one bash-era epoch's layer keys.
type LegacyEpoch struct {
	A string `json:"a"`
	B string `json:"b"`
}

// LegacyKeys looks up an epoch's layer keys.
type LegacyKeys func(epoch string) (LegacyEpoch, bool)

// SHA512Hex is `sha512sum | awk '{print $1}'` of a string.
func SHA512Hex(s string) string {
	sum := sha512.Sum512([]byte(s))
	return hex.EncodeToString(sum[:])
}

// DeriveLayer is the bash derive_512_subkey.
func DeriveLayer(master, label string) string { return SHA512Hex(master + "|" + label) }

// DeriveEpoch makes an epoch's layer keys from its master, as bash did.
func DeriveEpoch(master string, epoch int) LegacyEpoch {
	ep := strconv.Itoa(epoch)
	return LegacyEpoch{A: DeriveLayer(master, "ORANGEOS-LAYER-A-EP"+ep), B: DeriveLayer(master, "ORANGEOS-LAYER-B-EP"+ep)}
}

var reDigits = regexp.MustCompile(`^[0-9]+$`)

// ReadBashKeys reads a bash key folder (keys/ with archive/epoch_N/ under
// it) for migration. It returns the current epoch and every epoch's layer
// keys it could find. Layer key files are read as written, so files bash
// sealed always open with exactly the keys bash used.
func ReadBashKeys(keyDir string) (current int, epochs map[int]LegacyEpoch, err error) {
	epochs = map[int]LegacyEpoch{}
	read := func(dir string) (LegacyEpoch, bool) {
		a, e1 := os.ReadFile(filepath.Join(dir, "layer_a_512.key"))
		b, e2 := os.ReadFile(filepath.Join(dir, "layer_b_512.key"))
		if e1 == nil && e2 == nil && firstLine(a) != "" && firstLine(b) != "" {
			return LegacyEpoch{A: firstLine(a), B: firstLine(b)}, true
		}
		return LegacyEpoch{}, false
	}
	if b, e := os.ReadFile(filepath.Join(keyDir, "epoch")); e == nil {
		current, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	if current > 0 {
		if k, ok := read(keyDir); ok {
			epochs[current] = k
		}
	}
	arch, e := os.ReadDir(filepath.Join(keyDir, "archive"))
	if e == nil {
		for _, d := range arch {
			n, cerr := strconv.Atoi(strings.TrimPrefix(d.Name(), "epoch_"))
			if !d.IsDir() || cerr != nil || !strings.HasPrefix(d.Name(), "epoch_") {
				continue
			}
			if _, have := epochs[n]; have {
				continue
			}
			if k, ok := read(filepath.Join(keyDir, "archive", d.Name())); ok {
				epochs[n] = k
			}
		}
	}
	if len(epochs) == 0 {
		return current, epochs, errors.New("no Vault 512 keys found")
	}
	return current, epochs, nil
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

// SealLegacy writes a format 1 file exactly as the bash openssl engine did.
// ssh-vault no longer makes these; it is kept for compatibility tests.
func SealLegacy(infile, outfile, ep string, k LegacyEpoch) error {
	fi, err := os.Stat(infile)
	if err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file: %s", infile)
	}
	keyA, keyB := k.A, k.B
	plainSHA, err := fileSHA512(infile)
	if err != nil {
		return err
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

// OpenLegacy opens a format 1 file into outfile. It checks the seal before
// decrypting and the original file's SHA-512 after, as bash did. On any
// failure nothing is left at outfile.
func OpenLegacy(infile, outfile string, keys LegacyKeys) error {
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
	k, ok := keys(h.Epoch)
	if !ok {
		return fmt.Errorf("%w (epoch %s)", ErrNoLegacyKey, h.Epoch)
	}
	keyA, keyB := k.A, k.B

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
