package core

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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
	b, ok := s.m[id]
	if !ok {
		return nil, door.ErrHoleGone
	}
	return append([]byte(nil), b...), nil
}

func (s *memHoles) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, id)
	return nil
}

func unlockedEnv(t *testing.T, device string) *Env {
	t.Helper()
	e := newEnv(t)
	if err := e.Create(pass); err != nil {
		t.Fatal(err)
	}
	e.S.Device = device
	return e
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).Port
}

// answer waits for a question on d and answers it.
func answer(t *testing.T, d *Door, want string, yes bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if q := d.Pending(); q != nil {
			if !strings.Contains(q.Title+strings.Join(q.Lines, " "), want) {
				t.Fatalf("question %q %v, want one about %q", q.Title, q.Lines, want)
			}
			d.Answered(q, yes)
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no question about %q came", want)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A whole session through Env, as the screens drive it: open, code, join,
// the host's OK, a file each way with both sides allowing it, then close.
func TestDoorSessionThroughEnv(t *testing.T) {
	host := unlockedEnv(t, "chromebook")
	host.DoorStore = &memHoles{}
	if uri := os.Getenv("SSH_VAULT_TEST_PG"); uri != "" {
		host.DoorStore, host.S.PGURL = nil, uri // hole 2 in a real Postgres
	}
	host.S.GatePort = freeUDPPort(t)
	client := unlockedEnv(t, "pixel")

	if err := host.OpenHostSession(door.ModeControl); err == nil {
		t.Fatal("remote control opened before Door 3 exists")
	}
	if err := host.OpenHostSession(door.ModeTransfer); err != nil {
		t.Fatal(err)
	}
	defer host.CloseSession("test over")
	if err := host.OpenHostSession(door.ModeTransfer); err != ErrDoorBusy {
		t.Fatalf("second session: %v, want ErrDoorBusy", err)
	}
	code, _, err := host.AddSessionClient("pixel")
	if err != nil {
		t.Fatal(err)
	}
	run, err := client.StartJoin("127.0.0.1:"+itoa(host.S.GatePort), code)
	if err != nil {
		t.Fatal(err)
	}
	go run()
	defer client.CloseSession("test over")
	if !client.Door.Active() {
		t.Fatal("joining doesn't show as active")
	}

	var words string
	waitFor(t, "the check code", func() bool { words = client.Door.View().Words; return words != "" })
	answer(t, host.Door, words, true)
	waitFor(t, "the client to be in", func() bool { return client.Door.View().Client != nil })
	if got := client.Door.View().Peer; got != "chromebook" {
		t.Fatalf("client sees host %q", got)
	}
	if v := client.Door.View(); v.SSHPort == 0 {
		t.Fatal("no local port for OpenSSH through the door")
	}
	waitFor(t, "the host to list pixel", func() bool { return len(host.SessionPeers()) == 1 })

	// Client to host, allowed on the host.
	src := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(src, []byte("three holes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := client.SendItem("chromebook", src); err != nil {
		t.Fatal(err)
	}
	answer(t, host.Door, "upload of file 'notes.txt'", true)
	waitFor(t, "the upload", func() bool {
		x := client.Door.Transfers()
		return len(x) == 1 && x[0].Finished
	})
	if x := client.Door.Transfers()[0]; x.Failed {
		t.Fatalf("upload failed: %s", x.Result)
	}
	got, err := os.ReadFile(filepath.Join(host.P.Downloads, "notes.txt"))
	if err != nil || string(got) != "three holes" {
		t.Fatalf("host got %q, %v", got, err)
	}

	// Host to client, refused on the client.
	if err := host.SendItem("pixel", src); err != nil {
		t.Fatal(err)
	}
	answer(t, client.Door, "download of file 'notes.txt'", false)
	last := func() Transfer {
		x := host.Door.Transfers()
		return x[len(x)-1]
	}
	waitFor(t, "the refused download", func() bool {
		x := host.Door.Transfers()
		return len(x) == 2 && x[1].Outgoing && x[1].Finished
	})
	if x := last(); !x.Failed || !strings.Contains(x.Result, "declined") {
		t.Fatalf("refused download: %+v", x)
	}
	if _, err := os.Stat(filepath.Join(client.P.Downloads, "notes.txt")); err == nil {
		t.Fatal("a refused download was saved")
	}

	// Locking the host closes the session; the client sees it end.
	host.Lock()
	if host.Door != nil {
		t.Fatal("locking left the session open")
	}
	waitFor(t, "the client to see the end", func() bool { return client.Door.View().Ended != "" })
	if client.Door.Active() {
		t.Fatal("ended session still active")
	}
}

// Leaving while the host hasn't answered yet stops the join at once.
func TestDoorLeaveWhileWaiting(t *testing.T) {
	host := unlockedEnv(t, "chromebook")
	host.DoorStore = &memHoles{}
	host.S.GatePort = freeUDPPort(t)
	client := unlockedEnv(t, "pixel")
	if err := host.OpenHostSession(door.ModeTransfer); err != nil {
		t.Fatal(err)
	}
	defer host.CloseSession("test over")
	code, _, err := host.AddSessionClient("pixel")
	if err != nil {
		t.Fatal(err)
	}
	run, err := client.StartJoin("127.0.0.1:"+itoa(host.S.GatePort), code)
	if err != nil {
		t.Fatal(err)
	}
	d := client.Door
	done := make(chan struct{})
	go func() { run(); close(done) }()
	waitFor(t, "the check code", func() bool { return d.View().Words != "" })
	client.CloseSession("left")
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the join kept waiting after the client left")
	}
	if v := d.View(); v.Client != nil || v.Joining {
		t.Fatalf("left join still open: %+v", v)
	}
	// The host's question goes away unanswered, as a no.
	if q := host.Door.Pending(); q != nil {
		host.Door.Answered(q, true) // too late: the client is gone
	}
	if len(host.SessionPeers()) != 0 {
		t.Fatal("host lists a client that left")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
