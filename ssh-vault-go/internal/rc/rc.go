// Package rc is Door 3's remote control: a client that agrees lets the
// host open a shell, a tmux session or single commands on it, inside the
// three-hole door. ssh-vault runs the shell itself, so the client needs no
// SSH server and no root. Nobody can control a host.
//
// Both directions carry small frames on a door channel:
//
//	type (1 byte) | length (4 bytes, big endian) | payload
//
// The host sends input and window sizes; the client sends output and, at
// the end, the exit code.
package rc

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
)

// Channel kinds Door 3 uses inside the tunnel.
const (
	// ConsentKind is opened by the client once its person agreed to be
	// controlled. Its meta is a Grant.
	ConsentKind = "rc-ok"
	// ShellKind opens a shell (or tmux) on the client. Its meta is a
	// ShellRequest.
	ShellKind = "rc-shell"
	// CmdKind runs one command on the client. Its meta is a CmdRequest.
	CmdKind = "rc-cmd"
)

// Frame types.
const (
	fData   byte = 0 // input (host to client) or output (client to host)
	fResize byte = 1 // rows, cols as two uint16 (host to client)
	fExit   byte = 2 // exit code int32 then a message (client to host)
)

// maxFrame bounds one frame's payload.
const maxFrame = 1 << 16

// Escape is the key (Ctrl-]) that leaves a remote shell from the host's
// side without ending it on the client. tmux keeps running after it.
const Escape = 0x1d

// Stream is what a door channel offers.
type Stream interface {
	io.Reader
	io.Writer
	Close() error
}

// Size is a terminal size.
type Size struct{ Rows, Cols uint16 }

// ShellRequest asks the client for a shell, or for a tmux session when
// Tmux names one.
type ShellRequest struct {
	Term string `json:"term"`
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
	Tmux string `json:"tmux,omitempty"`
}

// CmdRequest asks the client to run one command.
type CmdRequest struct {
	Cmd string `json:"cmd"`
}

// Grant is what the client agreed to, sent to the host with ConsentKind.
type Grant struct {
	UntilUnix   int64 `json:"until"`
	IdleMinutes int   `json:"idle"`
}

// Exit is how a remote shell or command ended.
type Exit struct {
	Code int
	Msg  string
	// Left is set when the host's person left with Escape.
	Left bool
}

func (x Exit) String() string {
	switch {
	case x.Left:
		return "you left it"
	case x.Msg != "":
		return fmt.Sprintf("exit %d: %s", x.Code, x.Msg)
	}
	return fmt.Sprintf("exit %d", x.Code)
}

// ValidTmuxName says whether a tmux session name is safe to pass on.
func ValidTmuxName(s string) error {
	if s == "" || len(s) > 32 {
		return errors.New("a tmux session name is 1 to 32 characters")
	}
	for _, r := range s {
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_')) {
			return errors.New("a tmux session name uses letters, digits, - and _ only")
		}
	}
	return nil
}

// cleanTerm keeps a TERM value the host sent only if it looks like one.
func cleanTerm(t string) string {
	if t == "" || len(t) > 64 {
		return "xterm-256color"
	}
	for _, r := range t {
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-_.+", r))) {
			return "xterm-256color"
		}
	}
	return t
}

// ParseShell reads a ShellRequest.
func ParseShell(meta []byte) (ShellRequest, error) {
	var r ShellRequest
	if err := json.Unmarshal(meta, &r); err != nil {
		return r, errors.New("the shell request is damaged")
	}
	if r.Tmux != "" {
		if err := ValidTmuxName(r.Tmux); err != nil {
			return r, err
		}
	}
	r.Term = cleanTerm(r.Term)
	if r.Rows == 0 || r.Rows > 1000 {
		r.Rows = 24
	}
	if r.Cols == 0 || r.Cols > 1000 {
		r.Cols = 80
	}
	return r, nil
}

// ParseCmd reads a CmdRequest.
func ParseCmd(meta []byte) (CmdRequest, error) {
	var r CmdRequest
	if err := json.Unmarshal(meta, &r); err != nil {
		return r, errors.New("the command request is damaged")
	}
	r.Cmd = strings.TrimSpace(r.Cmd)
	if r.Cmd == "" {
		return r, errors.New("the command is empty")
	}
	if len(r.Cmd) > 4096 {
		return r, errors.New("the command is too long")
	}
	if strings.ContainsRune(r.Cmd, 0) {
		return r, errors.New("the command holds a NUL byte")
	}
	return r, nil
}

// ParseGrant reads a Grant.
func ParseGrant(meta []byte) (Grant, error) {
	var g Grant
	if err := json.Unmarshal(meta, &g); err != nil || g.UntilUnix <= 0 {
		return g, errors.New("the consent message is damaged")
	}
	return g, nil
}

// Meta encodes a request or grant.
func Meta(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

// --- frames ---

type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (f *frameWriter) write(kind byte, p []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for {
		n := len(p)
		if n > maxFrame {
			n = maxFrame
		}
		hdr := [5]byte{kind}
		binary.BigEndian.PutUint32(hdr[1:], uint32(n))
		if _, err := f.w.Write(append(hdr[:], p[:n]...)); err != nil {
			return err
		}
		p = p[n:]
		if len(p) == 0 {
			return nil
		}
	}
}

// Write sends data frames, so a frameWriter is an io.Writer for output.
func (f *frameWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := f.write(fData, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (f *frameWriter) resize(s Size) error {
	var b [4]byte
	binary.BigEndian.PutUint16(b[:2], s.Rows)
	binary.BigEndian.PutUint16(b[2:], s.Cols)
	return f.write(fResize, b[:])
}

func (f *frameWriter) exit(code int, msg string) error {
	if len(msg) > 512 {
		msg = msg[:512]
	}
	b := make([]byte, 4, 4+len(msg))
	binary.BigEndian.PutUint32(b, uint32(int32(code)))
	return f.write(fExit, append(b, msg...))
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if n > maxFrame {
		return 0, nil, errors.New("remote control frame too large")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	switch hdr[0] {
	case fData:
	case fResize:
		if n != 4 {
			return 0, nil, errors.New("bad window size frame")
		}
	case fExit:
		if n < 4 {
			return 0, nil, errors.New("bad exit frame")
		}
	default:
		return 0, nil, fmt.Errorf("unknown remote control frame %d", hdr[0])
	}
	return hdr[0], b, nil
}

func parseResize(b []byte) Size {
	return Size{Rows: binary.BigEndian.Uint16(b[:2]), Cols: binary.BigEndian.Uint16(b[2:])}
}

func parseExit(b []byte) Exit {
	return Exit{Code: int(int32(binary.BigEndian.Uint32(b[:4]))), Msg: string(b[4:])}
}
