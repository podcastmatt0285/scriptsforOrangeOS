package door

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

type memSealer struct {
	key    [32]byte
	mu     sync.Mutex
	locked bool
}

func newSealer() *memSealer {
	s := &memSealer{}
	_, _ = rand.Read(s.key[:])
	return s
}

func (s *memSealer) Seal(label string, p []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked {
		return nil, errors.New("locked")
	}
	a, _ := chacha20poly1305.NewX(s.key[:])
	n := make([]byte, a.NonceSize())
	_, _ = rand.Read(n)
	return a.Seal(n, n, p, []byte(label)), nil
}

func (s *memSealer) Open(label string, c []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.locked {
		return nil, errors.New("the app is locked")
	}
	a, _ := chacha20poly1305.NewX(s.key[:])
	return a.Open(nil, c[:a.NonceSize()], c[a.NonceSize():], []byte(label))
}

type memStore struct {
	mu   sync.Mutex
	rows map[string][]byte
}

func (m *memStore) Put(_ context.Context, id, _ string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rows == nil {
		m.rows = map[string][]byte{}
	}
	m.rows[id] = b
	return nil
}

func (m *memStore) Get(_ context.Context, id string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.rows[id]
	if !ok {
		return nil, ErrHoleGone
	}
	return b, nil
}

func (m *memStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.rows, id)
	return nil
}

func (m *memStore) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.rows)
}

func openTestHost(t *testing.T, approve func(string, string) bool, opener func(string) Opener) (*Host, *memStore) {
	t.Helper()
	store := &memStore{}
	h, err := OpenHost(HostConfig{Port: 0, ListenIP: "127.0.0.1", Mode: ModeTransfer, Name: "Host-desk",
		CodeTTL: time.Minute, Sealer: newSealer(), Store: store, Approve: approve, Opener: opener,
		Policy: RekeyPolicy{MinBytes: 1 << 20, MaxBytes: 2 << 20, Every: time.Minute}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close("test over") })
	return h, store
}

func TestGateSilentToStrangers(t *testing.T) {
	h, _ := openTestHost(t, nil, nil)
	if _, _, err := h.AddClient("phone"); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("udp", net.JoinHostPort("127.0.0.1", itoa(h.Port())))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	junk := make([]byte, KnockSize)
	for i := 0; i < 3; i++ {
		_, _ = rand.Read(junk)
		_, _ = c.Write(junk)
		_, _ = c.Write([]byte("hello?"))
	}
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, err := c.Read(buf); err == nil {
		t.Fatalf("the gate answered a stranger with %d bytes", n)
	}
	if h.BadPackets() < 6 {
		t.Fatalf("bad packets %d", h.BadPackets())
	}
	// A wrong code gets the same silence.
	_, err = Join(context.Background(), JoinConfig{Addr: net.JoinHostPort("127.0.0.1", itoa(h.Port())),
		Code: "0000-0000-0000-0000-0000", Sealer: newSealer()})
	var na ErrNoAnswer
	if !errors.As(err, &na) {
		t.Fatalf("wrong code: %v", err)
	}
}

func TestPairTransferAndRotate(t *testing.T) {
	hostWords := make(chan string, 1)
	got := make(chan string, 1)
	h, store := openTestHost(t,
		func(client, words string) bool { hostWords <- words; return client == "phone" },
		func(client string) Opener {
			return func(kind string, meta []byte) (func(*Channel), string) {
				return func(ch *Channel) {
					b, _ := io.ReadAll(ch)
					got <- client + ":" + string(meta) + ":" + itoa(len(b))
					_ = ch.Close()
				}, ""
			}
		})
	code, _, err := h.AddClient("phone")
	if err != nil {
		t.Fatal(err)
	}
	var clientWords, clientName, hostName string
	tun, err := Join(context.Background(), JoinConfig{
		Addr: net.JoinHostPort("127.0.0.1", itoa(h.Port())), Code: strings.ToLower(code), Sealer: newSealer(),
		Paired: func(host, client, mode, words string) {
			hostName, clientName, clientWords = host, client, words
		}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close("bye")
	if w := <-hostWords; w != clientWords || len(strings.Fields(w)) != 3 {
		t.Fatalf("check codes differ: host %q client %q", w, clientWords)
	}
	if hostName != "Host-desk" || clientName != "phone" || tun.Mode != ModeTransfer {
		t.Fatalf("hello: %q %q %q", hostName, clientName, tun.Mode)
	}
	ch, err := tun.OpenChannel("xfer", []byte("photos"), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 6<<20)
	if _, err := ch.Write(data); err != nil {
		t.Fatal(err)
	}
	_ = ch.CloseWrite()
	select {
	case s := <-got:
		if s != "phone:photos:"+itoa(len(data)) {
			t.Fatal(s)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("transfer timed out")
	}
	if tun.Rotations.Load() < 2 {
		t.Fatalf("only %d rotations for 6 MiB", tun.Rotations.Load())
	}
	// The code is spent: a second join with it meets silence.
	if _, err := Join(context.Background(), JoinConfig{Addr: net.JoinHostPort("127.0.0.1", itoa(h.Port())),
		Code: code, Sealer: newSealer()}); err == nil {
		t.Fatal("a spent code worked twice")
	}
	// Deleting the hole-2 row ends the session at the next rotation.
	for id := range store.rows {
		_ = store.Delete(context.Background(), id)
	}
	if ht := h.Tunnel("phone"); ht != nil {
		_ = ht.Rotate()
	}
	select {
	case <-tun.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("session survived its hole-2 row")
	}
}

func TestHostDeclines(t *testing.T) {
	h, store := openTestHost(t, func(string, string) bool { return false }, nil)
	code, _, _ := h.AddClient("stranger")
	_, err := Join(context.Background(), JoinConfig{Addr: net.JoinHostPort("127.0.0.1", itoa(h.Port())),
		Code: code, Sealer: newSealer()})
	if err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("declined join gave %v", err)
	}
	h.Close("done")
	if store.count() != 0 {
		t.Fatal("hole-2 row left behind")
	}
}

func itoa(n int) string {
	return strings.TrimSpace(strings.Replace(fmtInt(n), " ", "", -1))
}

func fmtInt(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
