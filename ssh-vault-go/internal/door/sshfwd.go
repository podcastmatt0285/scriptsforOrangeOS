package door

import (
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// SSHKind is the channel kind that carries OpenSSH inside the tunnel.
const SSHKind = "ssh"

// ServeSSH is the host side of OpenSSH inside the door: it joins a channel
// to the host's own sshd, which listens only on 127.0.0.1.
func ServeSSH(port int) func(*Channel) {
	return func(ch *Channel) {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
		if err != nil {
			_ = ch.Close()
			return
		}
		pipe(ch, c.(*net.TCPConn))
	}
}

// SSHForward is the client side: a port on 127.0.0.1 that leads through
// the tunnel to the host's sshd. Point ssh at it.
type SSHForward struct {
	ln *net.TCPListener
	t  *Tunnel
}

// ForwardSSH opens the local port. It closes with the tunnel.
func ForwardSSH(t *Tunnel) (*SSHForward, error) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	f := &SSHForward{ln: ln, t: t}
	go f.loop()
	go func() {
		<-t.Done()
		_ = ln.Close()
	}()
	return f, nil
}

// Port is the local port ssh should use.
func (f *SSHForward) Port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// Close stops taking new connections.
func (f *SSHForward) Close() { _ = f.ln.Close() }

func (f *SSHForward) loop() {
	for {
		c, err := f.ln.AcceptTCP()
		if err != nil {
			return
		}
		go func() {
			ch, err := f.t.OpenChannel(SSHKind, nil, 15*time.Second)
			if err != nil {
				_ = c.Close()
				return
			}
			pipe(ch, c)
		}()
	}
}

func pipe(ch *Channel, c *net.TCPConn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, c)
		_ = ch.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, ch)
		_ = c.CloseWrite()
	}()
	wg.Wait()
	_ = ch.Close()
	_ = c.Close()
}
