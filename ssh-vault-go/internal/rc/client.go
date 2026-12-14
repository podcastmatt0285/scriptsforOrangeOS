package rc

import (
	"bytes"
	"errors"
	"io"
	"sync"
)

// Attach runs an interactive remote shell on the host's side: bytes from
// in go to the client, its output goes to out, and each size sent on
// resize changes the remote window. Escape in the input leaves without
// waiting for the remote side. It returns when the remote program ends,
// the person leaves, or the stream fails. The caller stops in afterwards.
func Attach(st Stream, in io.Reader, out io.Writer, resize <-chan Size) (Exit, error) {
	fw := &frameWriter{w: st}
	var once sync.Once
	left := make(chan struct{})
	leave := func() {
		once.Do(func() {
			close(left)
			_ = st.Close()
		})
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := in.Read(buf)
			if n > 0 {
				p := buf[:n]
				if i := bytes.IndexByte(p, Escape); i >= 0 {
					if i > 0 {
						_ = fw.write(fData, p[:i])
					}
					leave()
					return
				}
				if fw.write(fData, p) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	if resize != nil {
		go func() {
			for {
				select {
				case z, ok := <-resize:
					if !ok {
						return
					}
					if fw.resize(z) != nil {
						return
					}
				case <-left:
					return
				}
			}
		}()
	}
	x, err := readOutput(st, out)
	select {
	case <-left:
		return Exit{Left: true}, nil
	default:
	}
	once.Do(func() { close(left) }) // stop the resize goroutine
	_ = st.Close()
	return x, err
}

// Run reads a single command's output to out and returns how it ended.
func Run(st Stream, out io.Writer) (Exit, error) {
	defer st.Close()
	return readOutput(st, out)
}

// ErrCutOff means the stream ended before the remote side said how the
// program ended.
var ErrCutOff = errors.New("the connection ended before the program did")

func readOutput(st Stream, out io.Writer) (Exit, error) {
	for {
		kind, b, err := readFrame(st)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return Exit{Code: -1}, ErrCutOff
			}
			return Exit{Code: -1}, err
		}
		switch kind {
		case fData:
			if _, err := out.Write(b); err != nil {
				return Exit{Code: -1}, err
			}
		case fExit:
			return parseExit(b), nil
		case fResize:
			return Exit{Code: -1}, errors.New("the client sent a window size")
		}
	}
}
