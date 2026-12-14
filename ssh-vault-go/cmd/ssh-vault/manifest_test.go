package main

import (
	"strings"
	"testing"
)

// manage-scripts finds tools with grep "CUSTOM_SCRIPT" and reads the lines
// that start with "# DESC:" and "# ARGS:", so each must be a whole line.
func TestManageScriptsLines(t *testing.T) {
	lines := strings.Split(manageScriptsLines, "\n")
	want := map[string]bool{"# CUSTOM_SCRIPT": false, "# DESC:": false, "# ARGS:": false}
	for _, l := range lines {
		for p := range want {
			if l == p || (strings.HasSuffix(p, ":") && strings.HasPrefix(l, p+" ")) {
				want[p] = true
			}
		}
	}
	for p, ok := range want {
		if !ok {
			t.Errorf("manifest has no %q line: %q", p, manageScriptsLines)
		}
	}
	if !strings.HasPrefix(manageScriptsLines, "\n") || !strings.HasSuffix(manageScriptsLines, "\n") {
		t.Error("manifest must start and end with a newline so its lines stand alone")
	}
	if !strings.Contains(manageScriptsLines, "# ARGS: --dry-run --status\n") {
		t.Error("ARGS must stay --dry-run --status, as the bash version offered")
	}
}

func TestManifestOptionNeedsNoManageScripts(t *testing.T) {
	t.Setenv("MANAGE_SCRIPTS_ACTIVE", "")
	if got := run([]string{"--manifest"}); got != 0 {
		t.Fatalf("--manifest exit %d, want 0", got)
	}
}
