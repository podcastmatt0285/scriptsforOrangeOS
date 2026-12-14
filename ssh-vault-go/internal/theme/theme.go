// Package theme holds the four colour themes and two glyph modes of
// ssh-vault, using the same 256-colour numbers as the bash version.
package theme

// Fixed colours shared by every theme (same escape codes as bash v0.2.3).
const (
	Reset  = "\x1b[0m"
	Bold   = "\x1b[1m"
	Dim    = "\x1b[2m"
	OK     = "\x1b[1;38;5;84m"
	Warn   = "\x1b[1;38;5;220m"
	Err    = "\x1b[1;38;5;203m"
	White  = "\x1b[1;38;5;255m"
	Text   = "\x1b[38;5;252m"
	Muted  = "\x1b[38;5;244m"
	BgHero = "\x1b[48;5;234m"
	BgCard = "\x1b[48;5;235m"
	BgKey  = "\x1b[48;5;237;38;5;221;1m"
)

// Names lists the themes in the order Settings cycles through them.
var Names = []string{"orangeos", "cyan", "matrix", "crimson"}

// Theme is one colour scheme plus the glyph set.
type Theme struct {
	Name   string
	Glyphs string // "nerd" or "ascii"

	Primary string
	Accent  string
	Alt     string
	Border  string
	BgSel   string

	Bullet string
	Arrow  string
	Shield string
}

// Get returns the theme by name ("orangeos" for anything unknown) with the
// given glyph mode ("ascii" or anything else for nerd).
func Get(name, glyphs string) Theme {
	t := Theme{Name: name}
	switch name {
	case "cyan":
		t.Primary = "\x1b[1;38;5;51m"
		t.Accent = "\x1b[1;38;5;117m"
		t.Alt = "\x1b[1;38;5;141m"
		t.Border = "\x1b[38;5;39m"
		t.BgSel = "\x1b[48;5;24m"
	case "matrix":
		t.Primary = "\x1b[1;38;5;46m"
		t.Accent = "\x1b[1;38;5;82m"
		t.Alt = "\x1b[1;38;5;34m"
		t.Border = "\x1b[38;5;40m"
		t.BgSel = "\x1b[48;5;22m"
	case "crimson":
		t.Primary = "\x1b[1;38;5;203m"
		t.Accent = "\x1b[1;38;5;216m"
		t.Alt = "\x1b[1;38;5;177m"
		t.Border = "\x1b[38;5;167m"
		t.BgSel = "\x1b[48;5;52m"
	default:
		t.Name = "orangeos"
		t.Primary = "\x1b[1;38;5;208m"
		t.Accent = "\x1b[1;38;5;220m"
		t.Alt = "\x1b[1;38;5;51m"
		t.Border = "\x1b[38;5;208m"
		t.BgSel = "\x1b[48;5;25m"
	}
	if glyphs == "ascii" {
		t.Glyphs = "ascii"
		t.Bullet, t.Arrow, t.Shield = "*", ">", "[S]"
	} else {
		t.Glyphs = "nerd"
		t.Bullet, t.Arrow, t.Shield = "◈", "▸", "⛨"
	}
	return t
}

// Next returns the theme name after the given one, wrapping around.
func Next(name string) string {
	for i, n := range Names {
		if n == name {
			return Names[(i+1)%len(Names)]
		}
	}
	return Names[0]
}
