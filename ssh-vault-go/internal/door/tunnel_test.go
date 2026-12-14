package door

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func tunnelPair(t *testing.T, policy RekeyPolicy, opener Opener) (*Tunnel, *Tunnel, func(), net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	holes := make([]byte, 3*SeedLen)
	_, _ = rand.Read(holes)
	var mu sync.Mutex
	src := func() ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]byte(nil), holes...), nil
	}
	var c2h, h2c [32]byte
	_, _ = rand.Read(c2h[:])
	_, _ = rand.Read(h2c[:])
	host := newTunnel(roleHost, a, func(string) { a.Close() }, src, holes, c2h, h2c, policy, opener)
	cli := newTunnel(roleClient, b, func(string) { b.Close() }, src, holes, c2h, h2c, policy, nil)
	host.Peer, cli.Peer = "client", "host"
	host.start()
	cli.start()
	return host, cli, func() { host.Close("test over"); cli.Close("test over") }, a
}

func TestTunnelChannelWithRotations(t *testing.T) {
	got := make(chan []byte, 1)
	opener := func(kind string, meta []byte) (func(*Channel), string) {
		if kind != "echo" {
			return nil, "no"
		}
		return func(ch *Channel) {
			b, _ := io.ReadAll(ch)
			got <- b
			_, _ = ch.Write([]byte("thanks"))
			_ = ch.CloseWrite()
		}, ""
	}
	pol := RekeyPolicy{MinBytes: 1 << 20, MaxBytes: 1 << 20, Every: time.Hour}
	host, cli, done, _ := tunnelPair(t, pol, opener)
	defer done()

	if _, err := cli.OpenChannel("nope", nil, 5*time.Second); err == nil {
		t.Fatal("a refused kind opened")
	}
	ch, err := cli.OpenChannel("echo", []byte("meta"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 5<<20+123)
	_, _ = rand.Read(data)
	go func() {
		for i := 0; i < len(data); i += 70000 {
			end := i + 70000
			if end > len(data) {
				end = len(data)
			}
			if _, err := ch.Write(data[i:end]); err != nil {
				t.Error(err)
				return
			}
			if i == 0 {
				if err := host.Rotate(); err != nil {
					t.Error(err)
				}
			}
		}
		_ = ch.CloseWrite()
	}()
	select {
	case b := <-got:
		if sha256.Sum256(b) != sha256.Sum256(data) {
			t.Fatalf("data changed in the tunnel (%d of %d bytes)", len(b), len(data))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("timed out")
	}
	reply, _ := io.ReadAll(ch)
	if string(reply) != "thanks" {
		t.Fatalf("reply %q", reply)
	}
	time.Sleep(1500 * time.Millisecond) // let the 1-second ticker catch up
	if host.Rotations.Load() < 3 || cli.Rotations.Load() < 3 {
		t.Fatalf("rotations host %d client %d, want at least 3 for 5 MiB", host.Rotations.Load(), cli.Rotations.Load())
	}
}

func TestTunnelHoleGoneEndsSession(t *testing.T) {
	a, b := net.Pipe()
	holes := make([]byte, 3*SeedLen)
	_, _ = rand.Read(holes)
	var c2h, h2c [32]byte
	gone := errors.New("hole 2 row is gone")
	host := newTunnel(roleHost, a, func(string) { a.Close() }, func() ([]byte, error) { return nil, gone }, holes, c2h, h2c, DefaultTransferPolicy(), nil)
	cli := newTunnel(roleClient, b, func(string) { b.Close() }, func() ([]byte, error) { return holes, nil }, holes, c2h, h2c, DefaultTransferPolicy(), nil)
	host.start()
	cli.start()
	if err := host.Rotate(); err == nil {
		t.Fatal("rotation went ahead without hole 2")
	}
	host.Close("hole gone")
	select {
	case <-cli.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("client stayed open")
	}
}

func TestTunnelWrongHolesFailProof(t *testing.T) {
	a, b := net.Pipe()
	h1 := bytes.Repeat([]byte{1}, 3*SeedLen)
	h2 := bytes.Repeat([]byte{2}, 3*SeedLen)
	var c2h, h2c [32]byte
	host := newTunnel(roleHost, a, func(string) { a.Close() }, func() ([]byte, error) { return h1, nil }, h1, c2h, h2c, DefaultTransferPolicy(), nil)
	cli := newTunnel(roleClient, b, func(string) { b.Close() }, func() ([]byte, error) { return h2, nil }, h2, c2h, h2c, DefaultTransferPolicy(), nil)
	host.start()
	cli.start()
	_ = cli.write(kKeepAlive, 0, nil)
	select {
	case <-host.Done():
		if !errors.Is(host.Err(), ErrProof) {
			t.Fatalf("host ended with %v", host.Err())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a packet with the wrong holes was accepted")
	}
}
