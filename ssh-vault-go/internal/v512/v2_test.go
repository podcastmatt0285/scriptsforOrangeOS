package v512

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var pass = []byte("a long sealing passphrase")

func TestV2RoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, v2Chunk - 1, v2Chunk, v2Chunk + 1, 3*v2Chunk + 77} {
		dir := t.TempDir()
		p, want := randomFile(t, dir, n)
		if err := Seal(p, p+".v512", pass); err != nil {
			t.Fatalf("seal %d: %v", n, err)
		}
		if Format(p+".v512") != 2 {
			t.Fatal("format not 2")
		}
		raw, _ := os.ReadFile(p + ".v512")
		chunks := (n + v2Chunk - 1) / v2Chunk
		if chunks == 0 {
			chunks = 1
		}
		if want := v2HeaderLen + n + chunks*tagOverhead; len(raw) != want {
			t.Fatalf("size %d: sealed length %d, want %d", n, len(raw), want)
		}
		out := filepath.Join(dir, "out")
		if err := Open(p+".v512", out, pass); err != nil {
			t.Fatalf("open %d: %v", n, err)
		}
		if got, _ := os.ReadFile(out); !bytes.Equal(got, want) {
			t.Fatalf("size %d mismatch", n)
		}
	}
}

func TestV2Rejects(t *testing.T) {
	dir := t.TempDir()
	p, _ := randomFile(t, dir, 3*v2Chunk+10)
	sealed := p + ".v512"
	if err := Seal(p, sealed, []byte("short")); err == nil {
		t.Fatal("short passphrase accepted")
	}
	if err := Seal(p, sealed, pass); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(sealed)
	out := filepath.Join(dir, "out")
	try := func(name string, b []byte, pw []byte) {
		t.Helper()
		f := filepath.Join(dir, name)
		os.WriteFile(f, b, 0o600)
		if err := Open(f, out, pw); err == nil {
			t.Errorf("%s: opened", name)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: output left behind", name)
		}
	}
	try("wrongpass", raw, []byte("not the right one"))
	flip := append([]byte{}, raw...)
	flip[len(flip)/2] ^= 1
	try("flipped", flip, pass)
	hdr := append([]byte{}, raw...)
	hdr[20] ^= 1 // salt
	try("header", hdr, pass)
	// Cut exactly after the first full chunk: the "last" flag catches it.
	try("truncated", raw[:v2HeaderLen+chunkSealLen], pass)
	try("cut-mid", raw[:len(raw)-5], pass)
	// Swap the first two chunks.
	sw := append([]byte{}, raw[:v2HeaderLen]...)
	sw = append(sw, raw[v2HeaderLen+chunkSealLen:v2HeaderLen+2*chunkSealLen]...)
	sw = append(sw, raw[v2HeaderLen:v2HeaderLen+chunkSealLen]...)
	sw = append(sw, raw[v2HeaderLen+2*chunkSealLen:]...)
	try("swapped", sw, pass)
	if err := Open(p, out, pass); !errors.Is(err, ErrNotV512) {
		t.Errorf("plain file: %v", err)
	}
	// Crafted header requesting > maxV2Memory must be rejected before Argon2id runs.
	oom := append([]byte{}, raw...)
	binary.BigEndian.PutUint32(oom[12:16], maxV2Memory+1024)
	try("excessive-memory", oom, pass)
}

func TestResealAndOpenAny(t *testing.T) {
	l := newStore(t)
	dir := t.TempDir()
	p, want := randomFile(t, dir, 70000)
	old := filepath.Join(dir, "song.mp3.v512")
	if err := l.Encrypt(p, old); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "o")
	if err := OpenAny(old, out, nil, l.keys()); err != nil {
		t.Fatal(err)
	}
	os.Remove(out)
	if _, err := Reseal(old, func(string) (LegacyEpoch, bool) { return LegacyEpoch{}, false }, pass); !errors.Is(err, ErrNoLegacyKey) {
		t.Fatalf("missing key: %v", err)
	}
	kept, err := Reseal(old, l.keys(), pass)
	if err != nil {
		t.Fatal(err)
	}
	if Format(old) != 2 || Format(kept) != 1 {
		t.Fatal("reseal formats wrong")
	}
	if err := OpenAny(old, out, pass, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); !bytes.Equal(got, want) {
		t.Fatal("mismatch after reseal")
	}
	if _, err := Reseal(old, l.keys(), pass); err == nil {
		t.Fatal("resealed a new-format file")
	}
}
