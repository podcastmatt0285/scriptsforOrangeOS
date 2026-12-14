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
	screenHas(t, m, "Role: NONE", "Host a file transfer session")
	press(m, "o")
	defer e.CloseSession("test over")
	screenHas(t, m, "Role: HOST", "File transfer", ":"+strconv.Itoa(e.S.GatePort), "Nobody yet")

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
	screenHas(t, cm, "Role: CLIENT", "In pixel's session as laptop", "Leave")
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

	m.scr = scrSettings
	eventually(t, "the question", func() bool { return e.Door.Pending() != nil })
	screenHas(t, m, "Let laptop in?", "CUSTOMIZATION")
	press(m, "j") // would move the menu; the question takes keys first
	if m.setSel != 0 {
		t.Fatal("a key went past the question")
	}
	press(m, "n")
	<-done
	if v := client.Door.View(); v.JoinErr == nil || !strings.Contains(v.JoinErr.Error(), "declined") {
		t.Fatalf("join after no: %+v", v)
	}
	press(m, "j")
	if m.setSel != 1 {
		t.Fatal("keys don't reach the screen after the answer")
	}
}
