package rc

import (
	"bytes"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type logLines struct {
	mu sync.Mutex
	l  []string
}

func (l *logLines) add(kind, d string) {
	l.mu.Lock()
	l.l = append(l.l, kind+" "+d)
	l.mu.Unlock()
}

func (l *logLines) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, x := range l.l {
		if strings.Contains(x, s) {
			return true
		}
	}
	return false
}

func newServer(t *testing.T) (*Server, *logLines) {
	t.Helper()
	lg := &logLines{}
	return &Server{Host: "vm", Log: lg.add, Shell: "/bin/sh"}, lg
}

// syncBuf is a bytes.Buffer safe to read while another goroutine writes.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestNothingRunsBeforeGrant(t *testing.T) {
	s, _ := newServer(t)
	if _, msg := s.OpenShell(Meta(ShellRequest{})); msg == "" {
		t.Fatal("a shell opened without consent")
	}
	if _, msg := s.OpenCmd(Meta(CmdRequest{Cmd: "true"})); msg == "" {
		t.Fatal("a command ran without consent")
	}
	if ok, _ := s.Granted(); ok {
		t.Fatal("granted before Grant")
	}
}

func TestCommandRunsAndIsLogged(t *testing.T) {
	s, lg := newServer(t)
	g := s.Grant(Limits{Idle: time.Minute, Max: time.Hour})
	if g.IdleMinutes != 1 || time.Until(time.Unix(g.UntilUnix, 0)) < 59*time.Minute {
		t.Fatalf("grant = %+v", g)
	}
	serve, msg := s.OpenCmd(Meta(CmdRequest{Cmd: "echo hello; echo oops >&2; exit 7"}))
	if msg != "" {
		t.Fatal(msg)
	}
	a, b := net.Pipe()
	go serve(a)
	var out bytes.Buffer
	x, err := Run(b, &out)
	if err != nil {
		t.Fatal(err)
	}
	if x.Code != 7 || !strings.Contains(out.String(), "hello") || !strings.Contains(out.String(), "oops") {
		t.Fatalf("exit %+v, out %q", x, out.String())
	}
	if !lg.has("vm ran a command here: echo hello; echo oops >&2; exit 7") || !lg.has("(exit 7)") {
		t.Fatalf("log: %v", lg.l)
	}
	if !strings.Contains(s.Last(), "ran a command") {
		t.Fatalf("last = %q", s.Last())
	}
}

func TestCommandStopsWhenHostLeaves(t *testing.T) {
	s, lg := newServer(t)
	s.Grant(Limits{Idle: time.Minute, Max: time.Hour})
	serve, _ := s.OpenCmd(Meta(CmdRequest{Cmd: "sleep 30"}))
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { serve(a); close(done) }()
	time.Sleep(200 * time.Millisecond)
	if s.Running() != 1 {
		t.Fatalf("running = %d", s.Running())
	}
	b.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the command kept running after the host left")
	}
	if s.Running() != 0 || !lg.has("ended (exit") {
		t.Fatalf("running %d, log %v", s.Running(), lg.l)
	}
}

func TestShellOverPTY(t *testing.T) {
	s, lg := newServer(t)
	s.Grant(Limits{Idle: time.Minute, Max: time.Hour})
	serve, msg := s.OpenShell(Meta(ShellRequest{Term: "xterm", Rows: 30, Cols: 100}))
	if msg != "" {
		t.Fatal(msg)
	}
	a, b := net.Pipe()
	go serve(a)
	inR, inW := io.Pipe()
	resize := make(chan Size, 1)
	out := &syncBuf{}
	res := make(chan Exit, 1)
	go func() {
		x, err := Attach(b, inR, out, resize)
		if err != nil {
			t.Error(err)
		}
		res <- x
	}()
	resize <- Size{Rows: 40, Cols: 120}
	time.Sleep(300 * time.Millisecond)
	io.WriteString(inW, "stty size; echo term=$TERM remote=$SSH_VAULT_REMOTE; exit 5\n")
	select {
	case x := <-res:
		if x.Code != 5 || x.Left {
			t.Fatalf("exit %+v; out %q", x, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the shell didn't end; out %q", out.String())
	}
	o := out.String()
	if !strings.Contains(o, "40 120") || !strings.Contains(o, "term=xterm remote=1") {
		t.Fatalf("out %q", o)
	}
	if !lg.has("vm opened a shell here") || !lg.has("(exit 5)") {
		t.Fatalf("log %v", lg.l)
	}
}

func TestEscapeLeavesAndEndsTheShell(t *testing.T) {
	s, _ := newServer(t)
	s.Grant(Limits{Idle: time.Minute, Max: time.Hour})
	serve, _ := s.OpenShell(Meta(ShellRequest{}))
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { serve(a); close(done) }()
	inR, inW := io.Pipe()
	res := make(chan Exit, 1)
	go func() {
		x, _ := Attach(b, inR, io.Discard, nil)
		res <- x
	}()
	time.Sleep(200 * time.Millisecond)
	inW.Write([]byte{'l', 's', Escape})
	select {
	case x := <-res:
		if !x.Left {
			t.Fatalf("exit %+v", x)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("escape didn't leave")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the shell on the client kept running")
	}
}

func TestStopKillsEverything(t *testing.T) {
	s, _ := newServer(t)
	s.Grant(Limits{Idle: time.Minute, Max: time.Hour})
	serve, _ := s.OpenCmd(Meta(CmdRequest{Cmd: "sleep 30"}))
	a, b := net.Pipe()
	res := make(chan Exit, 1)
	go serve(a)
	go func() { x, _ := Run(b, io.Discard); res <- x }()
	time.Sleep(200 * time.Millisecond)
	s.Stop()
	select {
	case x := <-res:
		if x.Code == 0 {
			t.Fatalf("exit %+v", x)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop didn't end the command")
	}
	if _, msg := s.OpenCmd(Meta(CmdRequest{Cmd: "true"})); msg == "" {
		t.Fatal("a command opened after Stop")
	}
	if ok, _ := s.Granted(); ok {
		t.Fatal("still granted after Stop")
	}
}

func TestExpiry(t *testing.T) {
	s, lg := newServer(t)
	s.Grant(Limits{Idle: 2 * time.Second, Max: time.Hour})
	now := time.Now()
	if why := s.Expired(now); why != "" {
		t.Fatal(why)
	}
	if why := s.Expired(now.Add(3 * time.Second)); !strings.Contains(why, "idle") {
		t.Fatalf("idle: %q", why)
	}
	s2, _ := newServer(t)
	s2.Grant(Limits{Idle: time.Hour, Max: 2 * time.Hour})
	if why := s2.Expired(time.Now().Add(2*time.Hour + time.Second)); why != "remote control reached its limit of 2 hours" {
		t.Fatalf("max: %q", why)
	}
	ended := make(chan string, 1)
	done := make(chan struct{})
	defer close(done)
	go s.Watch(done, func(r string) { ended <- r })
	select {
	case r := <-ended:
		if !strings.Contains(r, "idle for 2s") {
			t.Fatalf("reason %q", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch didn't end an idle session")
	}
	if !lg.has("Remote control by vm ended") {
		t.Fatalf("log %v", lg.l)
	}
}

func TestRequestsAreChecked(t *testing.T) {
	for _, n := range []string{"", "a b", "x;rm", strings.Repeat("a", 33), "ünï"} {
		if ValidTmuxName(n) == nil {
			t.Errorf("tmux name %q accepted", n)
		}
	}
	if ValidTmuxName("vault-1_a") != nil {
		t.Error("good tmux name refused")
	}
	r, err := ParseShell([]byte(`{"term":"x; rm -rf /","rows":0,"cols":5000}`))
	if err != nil || r.Term != "xterm-256color" || r.Rows != 24 || r.Cols != 80 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := ParseShell([]byte(`{"tmux":"a b"}`)); err == nil {
		t.Fatal("bad tmux name accepted")
	}
	for _, c := range []string{`{"cmd":"   "}`, `{"cmd":"a\u0000b"}`, `nope`} {
		if _, err := ParseCmd([]byte(c)); err == nil {
			t.Errorf("command %s accepted", c)
		}
	}
	if _, err := ParseGrant([]byte(`{"until":0}`)); err == nil {
		t.Fatal("empty grant accepted")
	}
}

func TestFramesSplitAndReject(t *testing.T) {
	var buf bytes.Buffer
	fw := &frameWriter{w: &buf}
	big := bytes.Repeat([]byte("z"), maxFrame*2+10)
	if _, err := fw.Write(big); err != nil {
		t.Fatal(err)
	}
	fw.exit(3, "bye")
	var got bytes.Buffer
	x, err := readOutput(struct {
		io.Reader
		io.Writer
		io.Closer
	}{&buf, io.Discard, io.NopCloser(nil)}, &got)
	if err != nil || x.Code != 3 || x.Msg != "bye" || !bytes.Equal(got.Bytes(), big) {
		t.Fatalf("%+v %v %d", x, err, got.Len())
	}
	bad := []byte{9, 0, 0, 0, 0}
	if _, _, err := readFrame(bytes.NewReader(bad)); err == nil {
		t.Fatal("unknown frame accepted")
	}
	huge := []byte{0, 0xff, 0xff, 0xff, 0xff}
	if _, _, err := readFrame(bytes.NewReader(huge)); err == nil {
		t.Fatal("huge frame accepted")
	}
}

func TestEnvSanitizesKioskVars(t *testing.T) {
	t.Setenv("MANAGE_SCRIPTS_ACTIVE", "1")
	t.Setenv("ORANGEOS_PRE_OS", "1")
	t.Setenv("PGPASSWORD", "secret")
	for _, kv := range env("xterm-256color") {
		for _, blocked := range []string{"MANAGE_SCRIPTS_ACTIVE=", "ORANGEOS_PRE_OS=", "PGPASSWORD="} {
			if strings.HasPrefix(kv, blocked) {
				t.Fatalf("remote env leaked %s", kv)
			}
		}
	}
}
