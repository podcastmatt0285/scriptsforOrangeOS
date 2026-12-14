package tui

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/term"

	"github.com/podcastmatt0285/scriptsforOrangeOS/ssh-vault-go/internal/theme"
)

// Console is the plain terminal the bash version used between dashboards
// (after exit_tui): wizards print lines, ask questions and hand the
// terminal to ssh, scp, tmux or a media player. It runs through Bubble
// Tea's Exec, which leaves the alt screen first and comes back after.
type Console struct {
	fn     func(c *Console)
	in     *bufio.Reader
	inFile *os.File
	out    io.Writer
	errw   io.Writer
	T      theme.Theme
}

func newConsole(t theme.Theme, fn func(c *Console)) *Console {
	return &Console{fn: fn, T: t, out: os.Stdout, errw: os.Stderr}
}

// SetStdin implements tea.ExecCommand.
func (c *Console) SetStdin(r io.Reader) {
	if f, ok := r.(*os.File); ok {
		c.inFile = f
	}
	c.in = bufio.NewReader(r)
}

// SetStdout implements tea.ExecCommand.
func (c *Console) SetStdout(w io.Writer) { c.out = w }

// SetStderr implements tea.ExecCommand.
func (c *Console) SetStderr(w io.Writer) { c.errw = w }

// Run implements tea.ExecCommand.
func (c *Console) Run() error {
	if c.in == nil {
		c.SetStdin(os.Stdin)
	}
	c.fn(c)
	return nil
}

// Out prints text as is.
func (c *Console) Out(s string) { io.WriteString(c.out, s) }

// Line prints one line (the bash `echo -e`).
func (c *Console) Line(format string, a ...any) {
	if len(a) == 0 {
		c.Out(format + "\n")
		return
	}
	c.Out(fmt.Sprintf(format, a...) + "\n")
}

// Hint prints muted explanation lines (the bash say_hint).
func (c *Console) Hint(lines ...string) {
	for _, l := range lines {
		c.Out(theme.Muted + l + theme.Reset + "\n")
	}
}

// Title prints a bold primary heading line.
func (c *Console) Title(text string) { c.Line("%s%s%s%s", c.T.Primary, theme.Bold, text, theme.Reset) }

// OK, Warn, Err and Muted print one coloured line each.
func (c *Console) OK(format string, a ...any)   { c.Line(theme.OK+format+theme.Reset, a...) }
func (c *Console) Warn(format string, a ...any) { c.Line(theme.Warn+format+theme.Reset, a...) }
func (c *Console) Err(format string, a ...any)  { c.Line(theme.Err+format+theme.Reset, a...) }
func (c *Console) Mute(format string, a ...any) { c.Line(theme.Muted+format+theme.Reset, a...) }

// Clear clears the screen (the bash `clear`).
func (c *Console) Clear() { c.Out("\x1b[H\x1b[2J\x1b[3J") }

func (c *Console) readLine() string {
	s, err := c.in.ReadString('\n')
	if err != nil && s == "" {
		return ""
	}
	return strings.TrimRight(s, "\r\n")
}

// Prompt is the bash prompt_line: a label, an optional [default], and a
// line of input (the default when left empty).
func (c *Console) Prompt(label, def string) string {
	c.Out("\n " + c.T.Alt + label + theme.Reset)
	if def != "" {
		c.Out(" " + theme.Muted + "[" + def + "]" + theme.Reset)
	}
	c.Out(": ")
	v := c.readLine()
	if v == "" {
		v = def
	}
	return v
}

// Secret is the bash prompt_secret: input without echo.
func (c *Console) Secret(label string) string {
	c.Out("\n " + c.T.Accent + label + theme.Reset + ": ")
	var v string
	if c.inFile != nil && term.IsTerminal(int(c.inFile.Fd())) && c.in.Buffered() == 0 {
		b, err := term.ReadPassword(int(c.inFile.Fd()))
		if err == nil {
			v = string(b)
		}
	} else {
		v = c.readLine()
	}
	c.Out("\n")
	return v
}

// Key reads one key press without echo (the bash `read -rsn1`). It
// returns "" if input ends.
func (c *Console) Key() string {
	if c.inFile != nil && term.IsTerminal(int(c.inFile.Fd())) && c.in.Buffered() == 0 {
		fd := int(c.inFile.Fd())
		old, err := term.MakeRaw(fd)
		if err == nil {
			defer term.Restore(fd, old)
		}
	}
	r, _, err := c.in.ReadRune()
	if err != nil {
		return ""
	}
	if r == 3 { // Ctrl-C in raw mode: treat as "back"
		return "q"
	}
	if r == 0x1b {
		// Swallow the rest of an arrow-key sequence.
		for c.in.Buffered() > 0 {
			c.in.ReadByte()
		}
		return "ESC"
	}
	return string(r)
}

// Pause is the bash pause_screen.
func (c *Console) Pause() {
	c.Out("\n " + theme.Muted + "Press Enter to return to dashboard..." + theme.Reset)
	c.readLine()
}

// Run gives the terminal to a program and waits for it.
func (c *Console) RunCmd(cmd *exec.Cmd) error {
	if c.inFile != nil {
		cmd.Stdin = c.inFile
	} else {
		cmd.Stdin = c.in
	}
	cmd.Stdout = c.out
	cmd.Stderr = c.errw
	return cmd.Run()
}
