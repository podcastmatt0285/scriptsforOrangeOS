package tui

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
)

type memHoles struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memHoles) Put(_ context.Context, id, _ string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string][]byte{}
	}
	s.m[id] = append([]byte(nil), b...)
	return nil
}

func (s *memHoles) Get(_ context.Context, id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.m[id]; ok {
		return append([]byte(nil), b...), nil
	}
	return nil, door.ErrHoleGone
}

func (s *memHoles) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

func press(m *Model, keys string) {
	for _, r := range keys {
		m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func screenHas(t *testing.T, m *Model, what ...string) string {
	t.Helper()
	got := m.Frame(84, 26).Plain()
	for _, w := range what {
		if !strings.Contains(got, w) {
			t.Fatalf("screen lacks %q:\n%s", w, got)
		}
	}
	return got
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The Doors screen on a host: open, show a code, then the "let them in"
// question over the screen, answered with y.
func TestDoorsScreenHost(t *testing.T) {
	m := fixedModel(t)
	e := m.env
	e.DoorStore = &memHoles{}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.S.GatePort = pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()

	press(m, "d")
	if m.scr != scrSession {
		t.Fatalf("d opened screen %d", m.scr)
	}
	screenHas(t, m, "You: not in one", "Start a session on this device")
	press(m, "o")
	defer e.CloseSession("test over")
	screenHas(t, m, "You: host", "File transfer", ":"+strconv.Itoa(e.S.GatePort), "Nobody yet")

	code, until, err := e.AddSessionClient("laptop")
	if err != nil {
		t.Fatal(err)
	}
	m.sess.code, m.sess.codeFor, m.sess.codeUntil = code, "laptop", until
	screenHas(t, m, "Code for laptop", code, "has a code")

	client := newTestEnv(t)
	if err := client.Create([]byte("client passphrase")); err != nil {
		t.Fatal(err)
	}
	client.S.Device = "laptop"
	run, err := client.StartJoin("127.0.0.1:"+strconv.Itoa(e.S.GatePort), code)
	if err != nil {
		t.Fatal(err)
	}
	go run()
	defer client.CloseSession("test over")

	eventually(t, "the question", func() bool { return e.Door.Pending() != nil })
	words := client.Door.View().Words
	screenHas(t, m, "Let laptop in?", words, " y ", "Allow")
	press(m, "o") // any other key leaves the question up
	if e.Door.Pending() == nil {
		t.Fatal("a stray key answered the question")
	}
	press(m, "y")
	eventually(t, "the client in", func() bool { return client.Door.View().Client != nil })
	eventually(t, "the host's list", func() bool { return len(e.SessionPeers()) == 1 })
	screenHas(t, m, "laptop", "connected")
	if strings.Contains(m.Frame(84, 26).Plain(), "Code for laptop") {
		t.Fatal("a used code is still on screen")
	}

	// The client's own screen.
	cm := fixedModel(t)
	cm.env = client
	cm.scr = scrSession
	screenHas(t, cm, "You: guest", "In pixel's session as laptop", "Leave")
}

// A question shows on any screen, and n refuses it.
func TestDoorQuestionOnOtherScreens(t *testing.T) {
	m := fixedModel(t)
	e := m.env
	e.DoorStore = &memHoles{}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.S.GatePort = pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	if err := e.OpenHostSession(door.ModeTransfer); err != nil {
		t.Fatal(err)
	}
	defer e.CloseSession("test over")
	code, _, err := e.AddSessionClient("laptop")
	if err != nil {
		t.Fatal(err)
	}
	client := newTestEnv(t)
	if err := client.Create([]byte("client passphrase")); err != nil {
		t.Fatal(err)
	}
	run, err := client.StartJoin("127.0.0.1:"+strconv.Itoa(e.S.GatePort), code)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { run(); close(done) }()
	defer client.CloseSession("test over")

	m.openMenu(settingsMenu)
	eventually(t, "the question", func() bool { return e.Door.Pending() != nil })
	screenHas(t, m, "Let laptop in?", "ABOUT THIS")
	press(m, "j") // would move the menu; the question takes keys first
	if m.menu[0].sel != 0 {
		t.Fatal("a key went past the question")
	}
	press(m, "n")
	<-done
	if v := client.Door.View(); v.JoinErr == nil || !strings.Contains(v.JoinErr.Error(), "declined") {
		t.Fatalf("join after no: %+v", v)
	}
	press(m, "j")
	if m.menu[0].sel != 1 {
		t.Fatal("keys don't reach the screen after the answer")
	}
}

// A sealed link between two clients as the screens show it: the host is
// asked to carry it, each client sees the safety words and confirms with y.
func TestDoorsScreenSealedLink(t *testing.T) {
	hm := fixedModel(t)
	h := hm.env
	h.DoorStore = &memHoles{}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.S.GatePort = pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	if err := h.OpenHostSession(door.ModeTransfer); err != nil {
		t.Fatal(err)
	}
	defer h.CloseSession("test over")
	hm.scr = scrSession

	join := func(name string) *Model {
		code, _, err := h.AddSessionClient(name)
		if err != nil {
			t.Fatal(err)
		}
		cm := fixedModel(t)
		cm.env.S.Device = name
		run, err := cm.env.StartJoin("127.0.0.1:"+strconv.Itoa(h.S.GatePort), code)
		if err != nil {
			t.Fatal(err)
		}
		go run()
		t.Cleanup(func() { cm.env.CloseSession("test over") })
		eventually(t, name+"'s question", func() bool { return h.Door.Pending() != nil })
		screenHas(t, hm, "Let "+name+" in?")
		press(hm, "y")
		eventually(t, name+" in", func() bool { return cm.env.Door.View().Client != nil })
		cm.scr = scrSession
		return cm
	}
	phone := join("phone")
	laptop := join("laptop")

	run, err := phone.env.LinkPeer("laptop")
	if err != nil {
		t.Fatal(err)
	}
	go run()
	eventually(t, "the carry question", func() bool { return h.Door.Pending() != nil })
	screenHas(t, hm, "Carry a sealed link?", "phone wants a sealed link to laptop", "can't read it")
	press(hm, "y")

	var words string
	eventually(t, "the words", func() bool {
		l := phone.env.Door.View().Links
		if len(l) == 1 && l[0].Words != "" && phone.env.Door.Pending() != nil && laptop.env.Door.Pending() != nil {
			words = l[0].Words
			return true
		}
		return false
	})
	screenHas(t, phone, "Do the safety words match?", words, "not through the host")
	press(phone, "y")
	eventually(t, "phone's screen", func() bool {
		return strings.Contains(phone.Frame(84, 26).Plain(), "waits for laptop's yes")
	})
	screenHas(t, laptop, "Do the safety words match?", words)
	press(laptop, "y")
	eventually(t, "both ready", func() bool {
		return strings.Contains(phone.Frame(84, 26).Plain(), "⇄ laptop") &&
			strings.Contains(phone.Frame(84, 26).Plain(), "ready ↑") &&
			strings.Contains(laptop.Frame(84, 26).Plain(), "ready ↑")
	})
	screenHas(t, hm, "Private links you pass along", "phone ⇄ laptop")
	screenHas(t, phone, "l  Private link", "l private link")
	// The smallest frame still shows every key.
	screenHas(t, phone)
	if got := phone.Frame(60, 24).Plain(); !strings.Contains(got, "b  Back") {
		t.Fatalf("narrow key bar is cut:\n%s", got)
	}
}

// Door 3 as the screens show it: r opens a control session, the client is
// asked on its screen, the host sees who it may control, the client shows
// the red bar on every screen, and ! ends it at once.
func TestDoorsScreenRemoteControl(t *testing.T) {
	hm := fixedModel(t)
	h := hm.env
	h.DoorStore = &memHoles{}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h.S.GatePort = pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	// Home item 3, Remote Control, then "Help someone else".
	press(hm, "3")
	screenHas(t, hm, "REMOTE CONTROL", "Help someone else")
	press(hm, "2")
	defer h.CloseSession("test over")
	screenHas(t, hm, "Kind: Remote control", "must say yes on its own screen")

	code, _, err := h.AddSessionClient("phone")
	if err != nil {
		t.Fatal(err)
	}
	cm := fixedModel(t)
	cm.env.S.Device = "phone"
	run, err := cm.env.StartJoin("127.0.0.1:"+strconv.Itoa(h.S.GatePort), code)
	if err != nil {
		t.Fatal(err)
	}
	go run()
	t.Cleanup(func() { cm.env.CloseSession("test over") })
	eventually(t, "the host's question", func() bool { return h.Door.Pending() != nil })
	screenHas(t, hm, "Let phone in?")
	press(hm, "y")
	eventually(t, "phone's question", func() bool { return cm.env.Door.Pending() != nil })
	cm.scr = scrSession
	screenHas(t, cm, "Let pixel control this device?", "shell, tmux and single commands on phone",
		"for up to 8 hours", "Press ! on any screen")
	screenHas(t, hm, "deciding", "waiting on a yes")
	press(cm, "!") // nothing to end yet: the question takes the key
	if cm.env.Door == nil {
		t.Fatal("! did something before the yes")
	}
	press(cm, "y")
	eventually(t, "the host to see the yes", func() bool { return len(h.Door.View().Controllable) == 1 })
	screenHas(t, hm, "you control", "h command line  t lasting one  c one command", "h  Shell", "t  Lasting", "c  Command")
	screenHas(t, cm, "pixel may control this device until", "or at once if you press !", "!  End now")
	// The bar shows on every screen.
	cm.scr = scrMain
	screenHas(t, cm, "⚠ PIXEL CAN CONTROL THIS DEVICE until", "press ! to end it now")
	if got := cm.Frame(64, 22).Plain(); !strings.Contains(got, "press ! to end") {
		t.Fatalf("narrow bar is cut:\n%s", got)
	}
	// Remote use counts as use for the idle lock.
	if u := cm.env.ControlLastUse(); u.IsZero() {
		t.Fatal("no last use while controlled")
	}
	press(cm, "!")
	if cm.env.Door != nil || cm.env.BeingControlled() {
		t.Fatal("! didn't end control")
	}
	screenHas(t, cm, "Ended pixel's control of this device")
	if strings.Contains(cm.Frame(84, 26).Plain(), "CAN CONTROL") {
		t.Fatal("the bar stayed after ending control")
	}
	eventually(t, "the host to lose phone", func() bool { return len(h.Door.View().Controllable) == 0 })
}
