package rc

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"unicode"
)

// FuzzReadFrame feeds the remote control frame reader whatever the other
// side might send. It must never panic, never hand back a frame larger
// than maxFrame, and only hand back frames whose size fits their type.
func FuzzReadFrame(f *testing.F) {
	var b bytes.Buffer
	fw := &frameWriter{w: &b}
	_ = fw.write(fData, []byte("hello"))
	_ = fw.resize(Size{Rows: 30, Cols: 100})
	_ = fw.exit(3, "done")
	f.Add(b.Bytes())
	f.Add([]byte{fResize, 0, 0, 0, 3, 1, 2, 3})
	f.Add([]byte{fExit, 0, 0, 0, 2, 1, 2})
	f.Add([]byte{9, 0, 0, 0, 0})
	f.Add([]byte{fData, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		for {
			kind, body, err := readFrame(r)
			if err != nil {
				return
			}
			if len(body) > maxFrame {
				t.Fatalf("frame of %d bytes accepted", len(body))
			}
			switch kind {
			case fData:
			case fResize:
				if len(body) != 4 {
					t.Fatalf("resize frame of %d bytes accepted", len(body))
				}
				_ = parseResize(body)
			case fExit:
				if len(body) < 4 {
					t.Fatalf("exit frame of %d bytes accepted", len(body))
				}
				_ = parseExit(body)
			default:
				t.Fatalf("unknown frame %d accepted", kind)
			}
		}
	})
}

// FuzzFrameRoundTrip checks that what the writer sends the reader gets back.
func FuzzFrameRoundTrip(f *testing.F) {
	f.Add([]byte("ls -la\n"), uint16(24), uint16(80), int32(0), "ok")
	f.Add(bytes.Repeat([]byte{0}, maxFrame+10), uint16(0), uint16(0), int32(-1), "")
	f.Fuzz(func(t *testing.T, data []byte, rows, cols uint16, code int32, msg string) {
		var b bytes.Buffer
		fw := &frameWriter{w: &b}
		if _, err := fw.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := fw.resize(Size{Rows: rows, Cols: cols}); err != nil {
			t.Fatal(err)
		}
		if err := fw.exit(int(code), msg); err != nil {
			t.Fatal(err)
		}
		var got []byte
		for {
			kind, body, err := readFrame(&b)
			if err != nil {
				t.Fatalf("reading back: %v", err)
			}
			if kind == fData {
				got = append(got, body...)
				continue
			}
			if kind != fResize {
				t.Fatalf("frame %d before the resize", kind)
			}
			if s := parseResize(body); s.Rows != rows || s.Cols != cols {
				t.Fatalf("size %v, want %d x %d", s, rows, cols)
			}
			break
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("data changed on the way: %d bytes in, %d out", len(data), len(got))
		}
		kind, body, err := readFrame(&b)
		if err != nil || kind != fExit {
			t.Fatalf("exit frame: %d %v", kind, err)
		}
		if len(msg) > 512 {
			msg = msg[:512] // the writer cuts long messages
		}
		if x := parseExit(body); x.Code != int(code) || x.Msg != msg {
			t.Fatalf("exit %+v, want %d %q", x, code, msg)
		}
		if _, _, err := readFrame(&b); err != io.EOF {
			t.Fatalf("left over after the exit frame: %v", err)
		}
	})
}

func safeName(s string, extra string) bool {
	for _, r := range s {
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(extra, r))) {
			return false
		}
	}
	return true
}

// FuzzParseRequests checks what a host's shell, command and consent
// messages can turn into on the client that runs them.
func FuzzParseRequests(f *testing.F) {
	f.Add([]byte(`{"term":"xterm-256color","rows":30,"cols":100,"tmux":"vault"}`))
	f.Add([]byte(`{"term":"$(reboot)","rows":0,"cols":65535,"tmux":"a;b"}`))
	f.Add([]byte(`{"cmd":"  uname -a  "}`))
	f.Add([]byte(`{"cmd":"a\u0000b"}`))
	f.Add([]byte(`{"until":1900000000,"idle":15}`))
	f.Add([]byte(`{"until":-1}`))
	f.Fuzz(func(t *testing.T, meta []byte) {
		if r, err := ParseShell(meta); err == nil {
			if r.Term == "" || len(r.Term) > 64 || !safeName(r.Term, "-_.+") {
				t.Fatalf("unsafe TERM %q passed", r.Term)
			}
			if r.Tmux != "" && (len(r.Tmux) > 32 || !safeName(r.Tmux, "-_")) {
				t.Fatalf("unsafe tmux name %q passed", r.Tmux)
			}
			if r.Rows == 0 || r.Rows > 1000 || r.Cols == 0 || r.Cols > 1000 {
				t.Fatalf("window size %d x %d passed", r.Rows, r.Cols)
			}
		}
		if c, err := ParseCmd(meta); err == nil {
			if c.Cmd == "" || len(c.Cmd) > 4096 || strings.ContainsRune(c.Cmd, 0) || strings.TrimSpace(c.Cmd) != c.Cmd {
				t.Fatalf("bad command %q passed", c.Cmd)
			}
		}
		if g, err := ParseGrant(meta); err == nil && g.UntilUnix <= 0 {
			t.Fatalf("grant with end time %d passed", g.UntilUnix)
		}
	})
}
