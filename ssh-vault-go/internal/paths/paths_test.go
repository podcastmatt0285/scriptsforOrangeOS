package paths

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaultUsesXDGRuntimeDir(t *testing.T) {
	rt := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_RUNTIME_DIR", rt)

	p := Default()
	wantRun := filepath.Join(rt, "ssh-vault")
	if p.RunDir != wantRun {
		t.Fatalf("RunDir = %q, want %q", p.RunDir, wantRun)
	}
	if p.RunSSHKey != filepath.Join(wantRun, "id_ed25519") {
		t.Fatalf("RunSSHKey = %q", p.RunSSHKey)
	}
	if !strings.HasPrefix(p.ConfigDir, home) {
		t.Fatalf("ConfigDir = %q, want under %q", p.ConfigDir, home)
	}
}

func TestDefaultHandlesMissingHome(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	p := Default()
	if !filepath.IsAbs(p.ConfigDir) || !filepath.IsAbs(p.DataDir) {
		t.Fatalf("expected absolute paths even with empty HOME, got cfg=%q data=%q", p.ConfigDir, p.DataDir)
	}
}
