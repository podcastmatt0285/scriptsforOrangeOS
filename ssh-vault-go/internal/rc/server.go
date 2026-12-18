package rc

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
)

// Limits are how long a client lets itself be controlled.
type Limits struct {
	Idle time.Duration // ends after this long with nothing from the host
	Max  time.Duration // ends after this long in total
}

// Server is the client's side of Door 3. Nothing runs until Grant.
type Server struct {
	// Host is the host's name, for the log.
	Host string
	// Log writes one line to this device's security log.
	Log func(kind, detail string)
	// Shell overrides the shell to run ($SHELL, then sh).
	Shell string

	mu      sync.Mutex
	granted bool
	limits  Limits
	since   time.Time
	until   time.Time
	ended   bool
	procs   map[*exec.Cmd]bool

	lastUse atomic.Int64 // unix nanoseconds of the host's last input
	open    atomic.Int32 // shells and commands running
	last    atomic.Value // string: the last thing the host did
}

// ErrNotAllowed means the client's person hasn't agreed (yet).
var ErrNotAllowed = errors.New("this device hasn't agreed to be controlled")

// Grant records the person's yes and returns what to tell the host.
func (s *Server) Grant(l Limits) Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.granted, s.limits, s.since, s.until = true, l, now, now.Add(l.Max)
	s.lastUse.Store(now.UnixNano())
	return Grant{UntilUnix: s.until.Unix(), IdleMinutes: int(l.Idle / time.Minute)}
}

// Granted says whether control is allowed now, and until when.
func (s *Server) Granted() (bool, time.Time) {
	if s == nil {
		return false, time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.granted && !s.ended, s.until
}

// LastUse is when the host last sent input or opened something.
func (s *Server) LastUse() time.Time {
	if s == nil {
		return time.Time{}
	}
	return time.Unix(0, s.lastUse.Load())
}

// Running is how many shells and commands the host has open here.
func (s *Server) Running() int {
	if s == nil {
		return 0
	}
	return int(s.open.Load())
}

// Last is the last thing the host did here, for the screen.
func (s *Server) Last() string {
	if s == nil {
		return ""
	}
	v, _ := s.last.Load().(string)
	return v
}

func (s *Server) touch() { s.lastUse.Store(time.Now().UnixNano()) }

// did logs something the host did here and shows it as the last action.
func (s *Server) did(detail string) {
	s.last.Store(time.Now().Format("15:04") + "  " + detail)
	s.log("DOOR", detail)
}

func (s *Server) log(kind, detail string) {
	if s.Log != nil {
		s.Log(kind, detail)
	}
}

// Expired says why control has to end now, or "".
func (s *Server) Expired(now time.Time) string {
	s.mu.Lock()
	granted, l, until := s.granted && !s.ended, s.limits, s.until
	s.mu.Unlock()
	if !granted {
		return ""
	}
	if !now.Before(until) {
		return fmt.Sprintf("remote control reached its limit of %s", human(l.Max))
	}
	if l.Idle > 0 && now.Sub(s.LastUse()) >= l.Idle {
		return fmt.Sprintf("remote control was idle for %s", human(l.Idle))
	}
	return ""
}

// Watch ends control when it expires: it calls end once and stops. It
// also stops when done closes.
func (s *Server) Watch(done <-chan struct{}, end func(reason string)) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case now := <-t.C:
			if why := s.Expired(now); why != "" {
				s.log("DOOR", "Remote control by "+s.Host+" ended: "+why)
				end(why)
				return
			}
		}
	}
}

// Stop ends control: nothing new opens and every running shell and
// command is killed.
func (s *Server) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.ended = true
	procs := s.procs
	s.procs = nil
	s.mu.Unlock()
	for c := range procs {
		kill(c)
	}
}

func (s *Server) allowed() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.granted || s.ended {
		return ErrNotAllowed
	}
	if !time.Now().Before(s.until) {
		return errors.New("remote control has reached its time limit")
	}
	return nil
}

// errEnded means control ended before the program could start.
var errEnded = errors.New("remote control has ended")

// start runs start (which starts c) and files c so Stop can kill it,
// unless control has ended. Both happen under the lock, so Stop never
// sees a program that is half started.
func (s *Server) start(c *exec.Cmd, start func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ended {
		return errEnded
	}
	if err := start(); err != nil {
		return err
	}
	if s.procs == nil {
		s.procs = map[*exec.Cmd]bool{}
	}
	s.procs[c] = true
	return nil
}

func (s *Server) untrack(c *exec.Cmd) {
	s.mu.Lock()
	delete(s.procs, c)
	s.mu.Unlock()
}

// kill ends a process and everything it started in its group.
func kill(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	if pg, err := syscall.Getpgid(c.Process.Pid); err == nil && pg == c.Process.Pid {
		_ = syscall.Kill(-pg, syscall.SIGHUP)
		_ = syscall.Kill(-pg, syscall.SIGKILL)
	}
	_ = c.Process.Kill()
}

func (s *Server) shellPath() string {
	if s.Shell != "" {
		return s.Shell
	}
	if sh := os.Getenv("SHELL"); sh != "" {
		if _, err := os.Stat(sh); err == nil {
			return sh
		}
	}
	if p, err := exec.LookPath("sh"); err == nil {
		return p
	}
	return "/bin/sh"
}

func home() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "/"
}

// env is this device's environment for remote programs, with TERM set and
// kiosk/launcher/database secrets stripped.
func env(term string) []string {
	out := []string{"TERM=" + term, "SSH_VAULT_REMOTE=1"}
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TERM=") || strings.HasPrefix(kv, "SSH_VAULT_REMOTE=") ||
			strings.HasPrefix(kv, "TMUX=") || strings.HasPrefix(kv, "TMUX_PANE=") ||
			strings.HasPrefix(kv, "MANAGE_SCRIPTS_ACTIVE=") ||
			strings.HasPrefix(kv, "ORANGEOS_PRE_OS=") ||
			strings.HasPrefix(kv, "PGPASSWORD=") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// OpenShell answers a ShellKind channel: it checks consent and returns the
// function that serves it, or why not.
func (s *Server) OpenShell(meta []byte) (func(Stream), string) {
	if err := s.allowed(); err != nil {
		return nil, err.Error()
	}
	req, err := ParseShell(meta)
	if err != nil {
		return nil, err.Error()
	}
	var c *exec.Cmd
	what := "a shell"
	if req.Tmux != "" {
		tm, err := exec.LookPath("tmux")
		if err != nil {
			return nil, "tmux isn't installed on this device"
		}
		c = exec.Command(tm, "new-session", "-A", "-s", req.Tmux)
		what = "tmux session '" + req.Tmux + "'"
	} else {
		c = exec.Command(s.shellPath(), "-l")
	}
	c.Dir, c.Env = home(), env(req.Term)
	s.touch()
	return func(st Stream) { s.runPTY(st, c, req, what) }, ""
}

func (s *Server) runPTY(st Stream, c *exec.Cmd, req ShellRequest, what string) {
	fw := &frameWriter{w: st}
	defer st.Close()
	var f *os.File
	err := s.start(c, func() (err error) {
		f, err = pty.StartWithSize(c, &pty.Winsize{Rows: req.Rows, Cols: req.Cols})
		return err
	})
	if err != nil {
		if err != errEnded {
			s.log("DOOR", fmt.Sprintf("Couldn't start %s for %s: %v", what, s.Host, err))
		}
		_ = fw.exit(-1, "couldn't start "+what+": "+err.Error())
		return
	}
	defer s.untrack(c)
	s.open.Add(1)
	defer s.open.Add(-1)
	s.did(fmt.Sprintf("%s opened %s here", s.Host, what))
	start := time.Now()

	// Input and window sizes from the host.
	go func() {
		for {
			kind, b, err := readFrame(st)
			if err != nil {
				// The host left or the session ended: end the program.
				// tmux keeps its session; only this client of it ends.
				kill(c)
				_ = f.Close()
				return
			}
			s.touch()
			switch kind {
			case fData:
				if _, err := f.Write(b); err != nil {
					return
				}
			case fResize:
				z := parseResize(b)
				if z.Rows > 0 && z.Cols > 0 {
					_ = pty.Setsize(f, &pty.Winsize{Rows: z.Rows, Cols: z.Cols})
				}
			}
		}
	}()

	_, _ = io.Copy(fw, f) // ends when the program's side of the pty closes
	code := exitCode(c.Wait())
	_ = f.Close()
	s.log("DOOR", fmt.Sprintf("%s's %s here ended after %s (exit %d)", s.Host, what,
		time.Since(start).Round(time.Second), code))
	_ = fw.exit(code, "")
}

// OpenCmd answers a CmdKind channel.
func (s *Server) OpenCmd(meta []byte) (func(Stream), string) {
	if err := s.allowed(); err != nil {
		return nil, err.Error()
	}
	req, err := ParseCmd(meta)
	if err != nil {
		return nil, err.Error()
	}
	s.touch()
	return func(st Stream) { s.runCmd(st, req.Cmd) }, ""
}

func (s *Server) runCmd(st Stream, cmd string) {
	fw := &frameWriter{w: st}
	defer st.Close()
	c := exec.Command(s.shellPath(), "-c", cmd)
	c.Dir, c.Env = home(), env("dumb")
	c.Stdout, c.Stderr = fw, fw
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	s.did(fmt.Sprintf("%s ran a command here: %s", s.Host, oneLine(cmd)))
	if err := s.start(c, c.Start); err != nil {
		_ = fw.exit(-1, "couldn't start it: "+err.Error())
		return
	}
	defer s.untrack(c)
	s.open.Add(1)
	defer s.open.Add(-1)
	// The host closing the channel stops the command.
	stop := make(chan struct{})
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := st.Read(buf); err != nil {
				select {
				case <-stop:
				default:
					kill(c)
				}
				return
			}
		}
	}()
	code := exitCode(c.Wait())
	close(stop)
	s.log("DOOR", fmt.Sprintf("%s's command here ended (exit %d)", s.Host, code))
	_ = fw.exit(code, "")
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if st, ok := ee.Sys().(syscall.WaitStatus); ok && st.Signaled() {
			return 128 + int(st.Signal())
		}
		return ee.ExitCode()
	}
	return -1
}

// oneLine fits a command on one log line.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func human(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		n := int(d / time.Hour)
		return fmt.Sprintf("%d hour%s", n, plural(n))
	case d >= time.Minute:
		n := int(d / time.Minute)
		return fmt.Sprintf("%d minute%s", n, plural(n))
	}
	return d.String()
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
