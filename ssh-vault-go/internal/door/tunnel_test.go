package door

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"strings"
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

// Both sides sending bad requests at once must not stall the session: the
// read loops queue their refusals instead of writing them, and a device
// that floods faster than refusals go out is dropped.
func TestTunnelBadRequestsDontStall(t *testing.T) {
	host, cli, done, _ := tunnelPair(t, RekeyPolicy{}, nil)
	defer done()
	var wg sync.WaitGroup
	for _, p := range []struct {
		tn *Tunnel
		id uint32
	}{{cli, 2}, {host, 1}} {
		wg.Add(1)
		go func(tn *Tunnel, id uint32) {
			defer wg.Done()
			for i := 0; i < 5000; i++ {
				if tn.write(kOpen, id, []byte{0}) != nil {
					return
				}
			}
		}(p.tn, p.id)
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("the session stalled with both sides refusing")
	}

	// A few bad requests are only refused; the session goes on.
	h2, c2, done2, _ := tunnelPair(t, RekeyPolicy{}, nil)
	defer done2()
	for i := 0; i < 10; i++ {
		if err := c2.write(kOpen, 2, []byte{0}); err != nil {
			t.Fatal(err)
		}
	}
	ch, err := c2.OpenChannel("nothing-here", nil, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("expected a refusal, got %v, %v", ch, err)
	}
	select {
	case <-h2.Done():
		t.Fatal("the host ended the session over ten bad requests")
	default:
	}
}

// Close returns even when the other side has stopped reading.
func TestTunnelCloseWhenPeerStopsReading(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	holes := make([]byte, 3*SeedLen)
	src := func() ([]byte, error) { return append([]byte(nil), holes...), nil }
	var c2h, h2c [32]byte
	host := newTunnel(roleHost, a, func(string) { a.Close() }, src, holes, c2h, h2c, RekeyPolicy{}, nil)
	host.start() // nobody ever reads b
	start := time.Now()
	closed := make(chan struct{})
	go func() { host.Close("bye"); close(closed) }()
	select {
	case <-closed:
	case <-time.After(closeWait + 3*time.Second):
		t.Fatal("Close hung on a peer that stopped reading")
	}
	if time.Since(start) < closeWait/2 {
		t.Log("closed early (write failed fast)")
	}
	select {
	case <-host.Done():
	default:
		t.Fatal("the tunnel didn't end")
	}
}
