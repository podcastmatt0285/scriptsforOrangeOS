package v512

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// legacyKeys is one epoch of bash-era keys made from a random master.
type legacy struct {
	ep string
	k  LegacyEpoch
}

func newStore(t *testing.T) legacy {
	t.Helper()
	m := make([]byte, 64)
	rand.Read(m)
	return legacy{ep: "1", k: DeriveEpoch(hex.EncodeToString(m), 1)}
}

func (l legacy) keys() LegacyKeys {
	return func(ep string) (LegacyEpoch, bool) { return l.k, ep == l.ep }
}

func (l legacy) Encrypt(in, out string) error { return SealLegacy(in, out, l.ep, l.k) }
func (l legacy) Decrypt(in, out string) error { return OpenLegacy(in, out, l.keys()) }
func (l legacy) Epoch() string                { return l.ep }
func (l legacy) layerKeys(string) (string, string, error) {
	return l.k.A, l.k.B, nil
}

func randomFile(t *testing.T, dir string, n int) (string, []byte) {
	t.Helper()
	b := make([]byte, n)
	rand.Read(b)
	p := filepath.Join(dir, "plain.bin")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p, b
}

func TestRoundTripSizes(t *testing.T) {
	s := newStore(t)
	for _, n := range []int{0, 1, 15, 16, 17, 32*1024 - 1, 32 * 1024, 100000} {
		dir := t.TempDir()
		p, want := randomFile(t, dir, n)
		if err := s.Encrypt(p, p+".v512"); err != nil {
			t.Fatalf("encrypt %d: %v", n, err)
		}
		out := filepath.Join(dir, "out.bin")
		if err := s.Decrypt(p+".v512", out); err != nil {
			t.Fatalf("decrypt %d: %v", n, err)
		}
		got, _ := os.ReadFile(out)
		if !bytes.Equal(got, want) {
			t.Fatalf("size %d: mismatch", n)
		}
	}
}

func TestTamperRejected(t *testing.T) {
	s := newStore(t)
	dir := t.TempDir()
	p, _ := randomFile(t, dir, 5000)
	s.Encrypt(p, p+".v512")
	b, _ := os.ReadFile(p + ".v512")
	lines := strings.SplitN(string(b), "\n", 2)
	payload := []byte(lines[1])
	if payload[10] == 'A' {
		payload[10] = 'B'
	} else {
		payload[10] = 'A'
	}
	os.WriteFile(p+".bad", []byte(lines[0]+"\n"+string(payload)), 0o600)
	out := filepath.Join(dir, "out")
	if err := s.Decrypt(p+".bad", out); err == nil {
		t.Fatal("tampered file opened")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("output left behind after failure")
	}
}

func TestReadBashKeys(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	m1 := strings.Repeat("a1", 64)
	m2 := strings.Repeat("b2", 64)
	write := func(d string, master string, ep int) {
		os.MkdirAll(d, 0o700)
		k := DeriveEpoch(master, ep)
		os.WriteFile(filepath.Join(d, "master_512.key"), []byte(master+"\n"), 0o600)
		os.WriteFile(filepath.Join(d, "layer_a_512.key"), []byte(k.A+"\n"), 0o600)
		os.WriteFile(filepath.Join(d, "layer_b_512.key"), []byte(k.B+"\n"), 0o600)
	}
	write(dir, m2, 2)
	os.WriteFile(filepath.Join(dir, "epoch"), []byte("2\n"), 0o600)
	write(filepath.Join(dir, "archive", "epoch_1"), m1, 1)
	cur, eps, err := ReadBashKeys(dir)
	if err != nil || cur != 2 || len(eps) != 2 {
		t.Fatalf("ReadBashKeys = %d %v %v", cur, eps, err)
	}
	if eps[1] != DeriveEpoch(m1, 1) || eps[2] != DeriveEpoch(m2, 2) {
		t.Fatal("wrong keys read")
	}
	if _, _, err := ReadBashKeys(t.TempDir()); err == nil {
		t.Fatal("empty folder gave keys")
	}
}

// bashEncrypt repeats the bash encrypt_triple_512 openssl commands.
func bashEncrypt(t *testing.T, s legacy, in, out string) {
	keyA, keyB, _ := s.layerKeys(s.Epoch())
	tmp1, tmp2 := out+".1", out+".2"
	run := func(pass string, args ...string) {
		cmd := exec.Command("openssl", args...)
		cmd.Stdin = nil
		r, w, _ := os.Pipe()
		cmd.ExtraFiles = []*os.File{r}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r.Close()
		w.WriteString(pass + "\n")
		w.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	run(keyA, "enc", "-aes-256-ctr", "-salt", "-pbkdf2", "-iter", "100000", "-md", "sha512", "-pass", "fd:3", "-in", in, "-out", tmp1)
	run(keyB, "enc", "-aes-256-cbc", "-salt", "-pbkdf2", "-iter", "100000", "-md", "sha512", "-pass", "fd:3", "-in", tmp1, "-out", tmp2)
	raw, _ := os.ReadFile(tmp2)
	payload := base64.StdEncoding.EncodeToString(raw)
	plain, _ := fileSHA512(in)
	seal := SHA512Hex(s.Epoch() + "|" + plain + "|" + payload)
	os.WriteFile(out, []byte("V512_HEADER|"+s.Epoch()+"|openssl|"+plain+"|"+seal+"\n"+payload+"\n"), 0o600)
}

// bashDecrypt repeats the bash decrypt_triple_512 openssl commands.
func bashDecrypt(t *testing.T, s legacy, in, out string) []byte {
	keyA, keyB, _ := s.layerKeys(s.Epoch())
	b, _ := os.ReadFile(in)
	lines := strings.SplitN(string(b), "\n", 2)
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(lines[1], "\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	tmp2 := out + ".2"
	tmp1 := out + ".1"
	os.WriteFile(tmp2, raw, 0o600)
	run := func(pass string, args ...string) {
		cmd := exec.Command("openssl", args...)
		r, w, _ := os.Pipe()
		cmd.ExtraFiles = []*os.File{r}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r.Close()
		w.WriteString(pass + "\n")
		w.Close()
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%v: %s", err, stderr.String())
		}
	}
	run(keyB, "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "100000", "-md", "sha512", "-pass", "fd:3", "-in", tmp2, "-out", tmp1)
	run(keyA, "enc", "-d", "-aes-256-ctr", "-pbkdf2", "-iter", "100000", "-md", "sha512", "-pass", "fd:3", "-in", tmp1, "-out", out)
	got, _ := os.ReadFile(out)
	return got
}

func TestOpenSSLCompatibility(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not installed")
	}
	s := newStore(t)
	for _, n := range []int{0, 1, 16, 4099, 70000} {
		dir := t.TempDir()
		p, want := randomFile(t, dir, n)
		// Go seals, bash's openssl commands open.
		if err := s.Encrypt(p, p+".v512"); err != nil {
			t.Fatal(err)
		}
		if got := bashDecrypt(t, s, p+".v512", filepath.Join(dir, "bash-out")); !bytes.Equal(got, want) {
			t.Fatalf("size %d: openssl could not open the Go file", n)
		}
		// bash's openssl commands seal, Go opens.
		bashEncrypt(t, s, p, p+".bash.v512")
		out := filepath.Join(dir, "go-out")
		if err := s.Decrypt(p+".bash.v512", out); err != nil {
			t.Fatalf("size %d: %v", n, err)
		}
		if got, _ := os.ReadFile(out); !bytes.Equal(got, want) {
			t.Fatalf("size %d: Go could not open the openssl file", n)
		}
	}
}

func TestGPGFiles(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}
	t.Setenv("GNUPGHOME", t.TempDir())
	s := newStore(t)
	keyA, keyB, _ := s.layerKeys(s.Epoch())
	dir := t.TempDir()
	p, want := randomFile(t, dir, 9000)
	gpgSym := func(pass, algo, in, out string) {
		cmd := exec.Command("gpg", "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback", "--passphrase-fd", "3",
			"--symmetric", "--cipher-algo", algo, "--s2k-digest-algo", "SHA512", "-o", out, in)
		r, w, _ := os.Pipe()
		cmd.ExtraFiles = []*os.File{r}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		r.Close()
		w.WriteString(pass + "\n")
		w.Close()
		if err := cmd.Wait(); err != nil {
			t.Skipf("gpg cannot run here: %v %s", err, stderr.String())
		}
	}
	gpgSym(keyA, "AES256", p, p+".1")
	gpgSym(keyB, "TWOFISH", p+".1", p+".2")
	raw, _ := os.ReadFile(p + ".2")
	payload := base64.StdEncoding.EncodeToString(raw)
	plain, _ := fileSHA512(p)
	seal := SHA512Hex(s.Epoch() + "|" + plain + "|" + payload)
	os.WriteFile(p+".v512", []byte("V512_HEADER|"+s.Epoch()+"|gpg|"+plain+"|"+seal+"\n"+payload+"\n"), 0o600)
	out := filepath.Join(dir, "o")
	if err := s.Decrypt(p+".v512", out); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, want) {
		t.Fatal("mismatch")
	}
}
