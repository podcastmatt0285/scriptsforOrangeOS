package tui

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestTarRoundTrip(t *testing.T) {
	src := t.TempDir()
	dir := filepath.Join(src, "album")
	if err := os.MkdirAll(filepath.Join(dir, "disc1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "disc1", "a.mp3"), []byte("tune"), 0o600); err != nil {
		t.Fatal(err)
	}
	arc := filepath.Join(src, "album.tar.gz")
	if err := tarDir(dir, arc); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if err := untar(arc, out); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(out, "album", "disc1", "a.mp3"))
	if err != nil || string(b) != "tune" {
		t.Fatalf("extracted %q %v", b, err)
	}
}

func TestUntarRefusesEscape(t *testing.T) {
	for _, name := range []string{"../evil", "/etc/evil", "a/../../evil"} {
		arc := filepath.Join(t.TempDir(), "x.tar.gz")
		f, _ := os.Create(arc)
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("x"))
		tw.Close()
		gz.Close()
		f.Close()
		out := t.TempDir()
		if err := untar(arc, out); err == nil {
			t.Errorf("%q: extracted without error", name)
		}
	}
}

func TestSafeNameAndRemotePath(t *testing.T) {
	if got := safeName("my song (live).mp3"); got != "mysonglive.mp3" {
		t.Errorf("safeName = %q", got)
	}
	if got := safeName(".."); got != "" {
		t.Errorf("safeName(..) = %q", got)
	}
	if got := remotePath("/home/m/Music/a.mp3"); got != "/home/m/Music/a.mp3" {
		t.Errorf("plain path changed: %q", got)
	}
	if got := remotePath("/home/m/My Music/a.mp3"); got != "'/home/m/My Music/a.mp3'" {
		t.Errorf("spaced path = %q", got)
	}
}

// TestUntarRefusesLinkChain builds links that each look like they stay in
// the folder when read alone, but lead out of it when followed together.
func TestUntarRefusesLinkChain(t *testing.T) {
	base := t.TempDir()
	out := filepath.Join(base, "downloads")
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	arc := filepath.Join(base, "x.tar.gz")
	f, _ := os.Create(arc)
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "d/", Mode: 0o700, Typeflag: tar.TypeDir})
	_ = tw.WriteHeader(&tar.Header{Name: "d/t", Linkname: "..", Typeflag: tar.TypeSymlink})
	_ = tw.WriteHeader(&tar.Header{Name: "e", Linkname: "d/t/..", Typeflag: tar.TypeSymlink})
	_ = tw.WriteHeader(&tar.Header{Name: "e/evil", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("x"))
	tw.Close()
	gz.Close()
	f.Close()
	_ = untar(arc, out)
	if _, err := os.Stat(filepath.Join(base, "evil")); err == nil {
		t.Fatal("a file was written outside the folder through a chain of links")
	}
}
