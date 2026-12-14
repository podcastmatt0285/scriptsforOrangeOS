package v512

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// cheapSeal makes a format 2 file the way Seal does, but with the lowest
// Argon2id cost Open accepts, so a fuzzer can open thousands of them.
func cheapSeal(t *testing.T, content, pass []byte) []byte {
	t.Helper()
	hdr := append([]byte(nil), magicV2...)
	hdr = binary.BigEndian.AppendUint32(hdr, 1)
	hdr = binary.BigEndian.AppendUint32(hdr, 8*1024)
	hdr = append(hdr, 1)
	hdr = append(hdr, bytes.Repeat([]byte{7}, v2SaltLen+v2PrefixLen)...)
	salt, prefix := hdr[17:17+v2SaltLen], hdr[17+v2SaltLen:]
	key := argon2.IDKey(pass, salt, 1, 8*1024, 1, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte(nil), hdr...)
	for i := uint64(0); ; i++ {
		n := min(len(content), v2Chunk)
		last := n == len(content)
		out = aead.Seal(out, nonceFor(prefix, i, last), content[:n], hdr)
		content = content[n:]
		if last {
			return out
		}
	}
}

func openBytes(t *testing.T, file, pass []byte) ([]byte, error) {
	t.Helper()
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in.v512"), filepath.Join(dir, "out")
	if err := os.WriteFile(in, file, 0o600); err != nil {
		t.Fatal(err)
	}
	err := Open(in, out, pass)
	got, rerr := os.ReadFile(out)
	if err != nil {
		if rerr == nil {
			t.Fatalf("Open failed (%v) but left a file behind", err)
		}
		ents, _ := os.ReadDir(dir)
		if len(ents) != 1 {
			t.Fatalf("Open failed (%v) and left %d files", err, len(ents)-1)
		}
		return nil, err
	}
	return got, rerr
}

// FuzzOpenV2Changed seals content, then changes, cuts or extends the file.
// Only the untouched file may open, and only to the original content.
func FuzzOpenV2Changed(f *testing.F) {
	f.Add([]byte("secret notes"), uint32(0), byte(0), uint32(0), false)
	f.Add([]byte(""), uint32(40), byte(1), uint32(0), false)
	f.Add([]byte("abc"), uint32(0), byte(0), uint32(5), false)
	f.Add([]byte("abc"), uint32(0), byte(0), uint32(0), true)
	f.Fuzz(func(t *testing.T, content []byte, pos uint32, mask byte, cut uint32, extend bool) {
		if len(content) > 3*v2Chunk {
			return
		}
		file := cheapSeal(t, content, pass)
		changed := false
		if mask != 0 {
			file[int(pos)%len(file)] ^= mask
			changed = true
		}
		if c := int(cut) % len(file); c > 0 {
			file = file[:len(file)-c]
			changed = true
		}
		if extend {
			file = append(file, 0)
			changed = true
		}
		got, err := openBytes(t, file, pass)
		if changed {
			if err == nil {
				t.Fatalf("a changed file opened (%d bytes out)", len(got))
			}
			return
		}
		if err != nil || !bytes.Equal(got, content) {
			t.Fatalf("the untouched file didn't open back: %v", err)
		}
		if _, err := openBytes(t, file, []byte("another passphrase")); err == nil {
			t.Fatal("opened with the wrong passphrase")
		}
	})
}

// FuzzOpenV2Raw feeds Open arbitrary files. Headers asking for more than
// the cheapest Argon2id cost are only checked for being read, not run.
func FuzzOpenV2Raw(f *testing.F) {
	f.Add(cheapSealSeed())
	f.Add(append(append([]byte(nil), magicV2...), make([]byte, 60)...))
	f.Add([]byte("SSHV512"))
	f.Fuzz(func(t *testing.T, file []byte) {
		if len(file) >= 17 && bytes.HasPrefix(file, magicV2) {
			tm := binary.BigEndian.Uint32(file[8:12])
			m := binary.BigEndian.Uint32(file[12:16])
			if tm > 1 || m > 8*1024 || file[16] > 2 {
				return
			}
		}
		if got, err := openBytes(t, file, pass); err == nil {
			// Only a file sealed with pass can open; the seed is one.
			if !bytes.Equal(file, cheapSealSeed()) {
				t.Fatalf("an arbitrary file opened to %d bytes", len(got))
			}
		}
	})
}

var seedFile []byte

func cheapSealSeed() []byte {
	if seedFile == nil {
		seedFile = cheapSeal(&testing.T{}, []byte("seed"), pass)
	}
	return seedFile
}

// FuzzReadHeader checks the bash-era header line reader.
func FuzzReadHeader(f *testing.F) {
	f.Add([]byte(headerTag + "|3|openssl|abc|def\nZm9v\n"))
	f.Add([]byte(headerTag + "|x|openssl|abc|def\n"))
	f.Add([]byte("|||\n"))
	f.Fuzz(func(t *testing.T, file []byte) {
		p := filepath.Join(t.TempDir(), "f.v512")
		if err := os.WriteFile(p, file, 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := ReadHeader(p)
		if err != nil {
			return
		}
		if !reDigits.MatchString(h.Epoch) || strings.ContainsAny(h.Engine+h.SHA+h.Seal, "|\n") {
			t.Fatalf("odd header passed: %+v", h)
		}
		_ = Format(p)
	})
}
