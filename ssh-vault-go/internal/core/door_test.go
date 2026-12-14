package core

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/door"
	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/rc"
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

	if err := host.OpenHostSession("bogus"); err == nil {
		t.Fatal("a session opened in an unknown mode")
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

// joinAs brings a client into host's session, the host letting it in.
func joinAs(t *testing.T, host *Env, name string) *Env {
	t.Helper()
	c := unlockedEnv(t, name)
	code, _, err := host.AddSessionClient(name)
	if err != nil {
		t.Fatal(err)
	}
	run, err := c.StartJoin("127.0.0.1:"+itoa(host.S.GatePort), code)
	if err != nil {
		t.Fatal(err)
	}
	go run()
	t.Cleanup(func() { c.CloseSession("test over") })
	var words string
	waitFor(t, name+"'s check code", func() bool { words = c.Door.View().Words; return words != "" })
	answer(t, host.Door, words, true)
	waitFor(t, name+" to be in", func() bool { return c.Door.View().Client != nil })
	return c
}

// Two clients send through a sealed link the host carries but can't read.
func TestSealedLinkThroughEnv(t *testing.T) {
	host := unlockedEnv(t, "chromebook")
	host.DoorStore = &memHoles{}
	host.S.GatePort = freeUDPPort(t)
	if err := host.OpenHostSession(door.ModeTransfer); err != nil {
		t.Fatal(err)
	}
	defer host.CloseSession("test over")
	phone := joinAs(t, host, "pixel")
	laptop := joinAs(t, host, "laptop")

	others, err := phone.SessionOthers()
	if err != nil || len(others) != 1 || others[0] != "laptop" {
		t.Fatalf("others: %v %v", others, err)
	}
	if _, err := phone.LinkPeer("pixel"); err == nil {
		t.Fatal("linked to itself")
	}
	run, err := phone.LinkPeer("laptop")
	if err != nil {
		t.Fatal(err)
	}
	go run()
	if _, err := phone.LinkPeer("laptop"); err == nil {
		t.Fatal("two links to the same client")
	}
	answer(t, host.Door, "pixel wants a sealed link to laptop", true)

	var pw, lw string
	waitFor(t, "both links", func() bool {
		p, l := phone.Door.View().Links, laptop.Door.View().Links
		if len(p) == 1 && len(l) == 1 && p[0].Words != "" && l[0].Words != "" {
			pw, lw = p[0].Words, l[0].Words
			return true
		}
		return false
	})
	if pw != lw || len(strings.Fields(pw)) != door.SafetyWordCount {
		t.Fatalf("safety words differ: %q %q", pw, lw)
	}
	if len(host.Door.View().Host.Relays()) != 1 {
		t.Fatal("the host doesn't list the relay")
	}
	answer(t, phone.Door, pw, true)
	waitFor(t, "phone's confirmation", func() bool { return len(phone.SealedPeers()) == 1 })

	src := filepath.Join(t.TempDir(), "plans.txt")
	if err := os.WriteFile(src, []byte("sealed from the host"), 0o600); err != nil {
		t.Fatal(err)
	}
	// laptop hasn't confirmed yet, so it refuses without asking anyone.
	if err := phone.SendSealed("laptop", src); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the early send to fail", func() bool {
		x := phone.Door.Transfers()
		return len(x) == 1 && x[0].Finished
	})
	if x := phone.Door.Transfers()[0]; !x.Failed || !strings.Contains(x.Result, "aren't confirmed on laptop") {
		t.Fatalf("early send: %+v", x)
	}
	answer(t, laptop.Door, lw, true)
	waitFor(t, "laptop's confirmation to reach phone", func() bool {
		l := phone.Door.View().Links
		return len(l) == 1 && l[0].OKPeer
	})

	if err := phone.SendSealed("laptop", src); err != nil {
		t.Fatal(err)
	}
	answer(t, laptop.Door, "sealed transfer of file 'plans.txt' (20 B) from pixel", true)
	waitFor(t, "the sealed send", func() bool {
		x := phone.Door.Transfers()
		return len(x) == 2 && x[1].Finished
	})
	if x := phone.Door.Transfers()[1]; x.Failed {
		t.Fatalf("sealed send failed: %s", x.Result)
	}
	got, err := os.ReadFile(filepath.Join(laptop.P.Downloads, "plans.txt"))
	if err != nil || string(got) != "sealed from the host" {
		t.Fatalf("laptop got %q, %v", got, err)
	}
	if x := laptop.Door.Transfers(); len(x) != 1 || x[0].Peer != "pixel (sealed)" {
		t.Fatalf("laptop transfers: %+v", x)
	}

	// laptop closes the link; it goes from both sides and from the host.
	laptop.UnlinkPeer("pixel", "done for now")
	waitFor(t, "the link to close", func() bool {
		return len(phone.Door.View().Links) == 0 && len(laptop.Door.View().Links) == 0 &&
			len(host.Door.View().Host.Relays()) == 0
	})

	// Words that don't match close the new link at once.
	run, err = laptop.LinkPeer("pixel")
	if err != nil {
		t.Fatal(err)
	}
	go run()
	answer(t, host.Door, "laptop wants a sealed link to pixel", true)
	waitFor(t, "the second link", func() bool {
		l := phone.Door.View().Links
		return len(l) == 1 && l[0].Words != ""
	})
	answer(t, phone.Door, "Do the safety words match", false)
	waitFor(t, "the refused link to close", func() bool {
		return len(phone.Door.View().Links) == 0 && len(laptop.Door.View().Links) == 0
	})
	// laptop's own words question is gone with the link: a no.
	if q := laptop.Door.Pending(); q != nil && strings.Contains(q.Title, "safety") {
		laptop.Door.Answered(q, true)
	}
	if len(laptop.SealedPeers()) != 0 {
		t.Fatal("a refused link can still send")
	}
}

// Door 3 through Env: a client says yes, the host runs a command and a
// shell on it, nothing else crosses a control session, and the client
// ends it at once. A second client says no and leaves.
func TestRemoteControlThroughEnv(t *testing.T) {
	host := unlockedEnv(t, "chromebook")
	host.DoorStore = &memHoles{}
	host.S.GatePort = freeUDPPort(t)
	if err := host.OpenHostSession(door.ModeControl); err != nil {
		t.Fatal(err)
	}
	defer host.CloseSession("test over")
	if p := host.doorPolicy(door.ModeControl); p.Every != time.Minute || p.MinBytes != 64<<20 || p.MaxBytes != 64<<20 {
		t.Fatalf("Door 3 policy %+v", p)
	}
	phone := joinAs(t, host, "pixel")
	if v := phone.Door.View(); v.Mode != door.ModeControl || v.SSHPort != 0 {
		t.Fatalf("client view: mode %q, ssh port %d", v.Mode, v.SSHPort)
	}

	// Nothing runs before the client's yes.
	if _, err := host.RemoteCommand("pixel", "true"); err == nil || !strings.Contains(err.Error(), "hasn't agreed") {
		t.Fatalf("command before consent: %v", err)
	}
	if phone.BeingControlled() {
		t.Fatal("controlled before saying yes")
	}
	answer(t, phone.Door, "control this device", true)
	waitFor(t, "the host to see the yes", func() bool { return len(host.Door.View().Controllable) == 1 })
	if c := host.Door.View().Controllable[0]; c.Name != "pixel" || c.Idle != 15 || time.Until(c.Until) < 7*time.Hour {
		t.Fatalf("controllable %+v", c)
	}
	if !phone.BeingControlled() || phone.ControlLastUse().IsZero() {
		t.Fatal("the client doesn't show it's controlled")
	}

	// A control session carries nothing else.
	f := filepath.Join(t.TempDir(), "x.txt")
	os.WriteFile(f, []byte("x"), 0o600)
	if err := host.SendItem("pixel", f); err != errControlOnly {
		t.Fatalf("host send: %v", err)
	}
	if err := phone.SendItem("chromebook", f); err != errControlOnly {
		t.Fatalf("client send: %v", err)
	}
	if _, err := phone.LinkPeer("laptop"); err != errControlOnly {
		t.Fatalf("link: %v", err)
	}
	if _, err := phone.Door.View().Client.OpenChannel(door.SSHKind, nil, 5*time.Second); err == nil {
		t.Fatal("the client reached the host's sshd in a control session")
	}
	if _, err := host.Door.View().Host.Tunnel("pixel").OpenChannel(door.XferKind, nil, 5*time.Second); err == nil {
		t.Fatal("the host offered a file in a control session")
	}

	// A single command.
	if _, err := host.RemoteCommand("laptop", "true"); err == nil {
		t.Fatal("ran a command on someone not in the session")
	}
	st, err := host.RemoteCommand("pixel", "echo hi from $SSH_VAULT_REMOTE; exit 4")
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	x, err := rc.Run(st, &out)
	if err != nil || x.Code != 4 || !strings.Contains(out.String(), "hi from 1") {
		t.Fatalf("command: %+v %v %q", x, err, out.String())
	}

	// A shell.
	st, err = host.RemoteShell("pixel", "xterm", rc.Size{Rows: 24, Cols: 80}, "")
	if err != nil {
		t.Fatal(err)
	}
	inR, inW := io.Pipe()
	defer inW.Close()
	go func() {
		time.Sleep(300 * time.Millisecond)
		io.WriteString(inW, "echo shell-ok; exit\n")
	}()
	var sh strings.Builder
	x, err = rc.Attach(st, inR, &sh, nil)
	if err != nil || x.Code != 0 || !strings.Contains(sh.String(), "shell-ok") {
		t.Fatalf("shell: %+v %v %q", x, err, sh.String())
	}
	if _, err := host.RemoteShell("pixel", "xterm", rc.Size{}, "bad name"); err == nil {
		t.Fatal("bad tmux name accepted")
	}
	if !strings.Contains(phone.Door.View().Control.Last, "chromebook opened a shell here") {
		t.Fatalf("last: %q", phone.Door.View().Control.Last)
	}
	logs := readLog(t, phone)
	for _, want := range []string{"chromebook may control this device until", "chromebook ran a command here: echo hi from $SSH_VAULT_REMOTE; exit 4", "chromebook opened a shell here"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("client log lacks %q:\n%s", want, logs)
		}
	}

	// A second client says no and leaves.
	laptop := joinAs(t, host, "laptop")
	answer(t, laptop.Door, "control this device", false)
	waitFor(t, "laptop to leave", func() bool { return laptop.Door.View().Ended != "" })
	if got := laptop.Door.View().Ended; got != "laptop said no to remote control" {
		t.Fatalf("laptop ended: %q", got)
	}

	// The client ends it at once.
	phone.EndControl()
	if phone.Door != nil || phone.BeingControlled() {
		t.Fatal("still controlled after ending it")
	}
	waitFor(t, "the host to lose pixel", func() bool { return len(host.Door.View().Controllable) == 0 })
	if _, err := host.RemoteCommand("pixel", "true"); err == nil {
		t.Fatal("ran a command after the client ended control")
	}
}

func readLog(t *testing.T, e *Env) string {
	t.Helper()
	return strings.Join(e.Log.Tail(200), "\n")
}
