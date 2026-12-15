package tui

import (
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// walkMenus visits n and every menu under it once.
func walkMenus(n *menuNode, fn func(*menuNode)) {
	seen := map[*menuNode]bool{}
	var walk func(*menuNode)
	walk = func(n *menuNode) {
		if seen[n] {
			return
		}
		seen[n] = true
		fn(n)
		for _, it := range n.items {
			if it.sub != nil {
				walk(it.sub)
			}
		}
	}
	walk(n)
}

// Every menu line opens something, explains itself, and fits a 64-column
// screen; no menu is longer than the 9 number keys.
func TestMenusWellFormed(t *testing.T) {
	m := fixedModel(t)
	for _, root := range homeMenus[1:] {
		walkMenus(root, func(n *menuNode) {
			if n.title == "" || n.intro == "" || n.help == "" {
				t.Errorf("%q: missing title, intro or help topic", n.title)
			}
			if len(n.items) == 0 || len(n.items) > 9 {
				t.Errorf("%s: %d items", n.title, len(n.items))
			}
			keys := map[string]bool{}
			for _, it := range n.items {
				if (it.sub == nil) == (it.act == nil) {
					t.Errorf("%s / %s: needs exactly one of sub and act", n.title, it.label)
				}
				if it.hint == "" || len(it.about) == 0 {
					t.Errorf("%s / %s: needs a hint and an about text", n.title, it.label)
				}
				// 64 columns: the CHOOSE box fits 29 runes, "N " included.
				if l := len([]rune(menuLabel(m, it))); l > 27 {
					t.Errorf("%s / %s: label is %d runes, too wide for 64 columns", n.title, it.label, l)
				}
				if it.key != "" {
					if strings.Contains("jklhbq?", it.key) || keys[it.key] {
						t.Errorf("%s / %s: key %q clashes", n.title, it.label, it.key)
					}
					keys[it.key] = true
				}
			}
		})
	}
}

// Numbers and letters pick lines; b goes up one level and then home.
func TestMenuNavigation(t *testing.T) {
	m := fixedModel(t)
	press(m, "4")
	if m.scr != scrMenu || m.topMenu().node != settingsMenu {
		t.Fatal("4 doesn't open Settings")
	}
	press(m, "1")
	if m.topMenu().node != computersMenu {
		t.Fatal("1 in Settings doesn't open My computers")
	}
	press(m, "5")
	if m.topMenu().node != filesMenu {
		t.Fatal("5 in My computers doesn't open Files")
	}
	press(m, "b")
	m.Update(tea.KeyMsg{Type: tea.KeyLeft})
	if m.topMenu().node != settingsMenu {
		t.Fatal("b and Left don't go back up")
	}
	m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	if m.scr != scrMain {
		t.Fatal("Esc at the top doesn't go home")
	}
	press(m, "k")
	if m.scr != scrMenu || m.topMenu().node != lockMenu {
		t.Fatal("k on the home screen doesn't open Lock or unlock a file")
	}
	press(m, "q")
	press(m, "1")
	if m.scr != scrSession {
		t.Fatal("1 on the home screen doesn't open the session screen")
	}
	press(m, "b")
	press(m, "d")
	if m.scr != scrSession {
		t.Fatal("d on the home screen doesn't open the session screen")
	}
}

// TestHelpTopics checks every menu's help topic has pages that fit a
// phone screen: at most 17 lines a page and 60 columns a line.
func TestHelpTopics(t *testing.T) {
	topics := map[string]bool{"main": true, "session": true}
	for _, n := range homeMenus {
		if n != nil {
			walkMenus(n, func(n *menuNode) { topics[n.help] = true })
		}
	}
	for topic := range topics {
		pages := helpTopic(topic, "D")
		if len(pages) == 0 || pages[0].title == "◈ HELP" {
			t.Errorf("topic %q has no help", topic)
		}
		for _, pg := range pages {
			if len(pg.lines) > 17 {
				t.Errorf("%s %q: %d lines, max 17", topic, pg.title, len(pg.lines))
			}
			for _, l := range pg.lines {
				if n := len([]rune(l)); n > 60 {
					t.Errorf("%s %q: line too wide (%d): %s", topic, pg.title, n, l)
				}
			}
		}
	}
}
