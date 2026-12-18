package theme

import (
	"strings"
	"testing"
)

func TestLinuxConsoleFallback(t *testing.T) {
	t.Setenv("TERM", "linux")
	if !IsLinuxConsole() {
		t.Fatal("expected IsLinuxConsole() == true for TERM=linux")
	}
	th := Get("orangeos", "nerd")
	if th.Glyphs != "ascii" || th.Bullet != "*" || th.Arrow != ">" || th.Shield != "[S]" {
		t.Fatalf("expected ASCII glyphs on linux console, got %+v", th)
	}
	if strings.Contains(th.Primary, "38;5;") || strings.Contains(th.BgSel, "48;5;") {
		t.Fatalf("expected 16-color escapes on linux console, got %+v", th)
	}

	t.Setenv("TERM", "xterm-256color")
	if IsLinuxConsole() {
		t.Fatal("expected IsLinuxConsole() == false for TERM=xterm-256color")
	}
	th2 := Get("orangeos", "nerd")
	if th2.Glyphs != "nerd" || th2.Bullet != "◈" {
		t.Fatalf("expected nerd glyphs on xterm-256color, got %+v", th2)
	}
}
