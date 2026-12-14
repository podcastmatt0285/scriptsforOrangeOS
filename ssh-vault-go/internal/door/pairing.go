package door

import (
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// The knock is exactly KnockSize bytes and reads as noise: a 16-byte random
// value, then the first message of a Noise NNpsk0 handshake (the client's
// ephemeral X25519 key and a payload sealed with a key from the code). The
// payload's tag is the knock's tag: only the right code opens it.
const (
	KnockSize      = 512
	knockNonceLen  = 16
	knockPayload   = KnockSize - knockNonceLen - 32 - chacha20poly1305.Overhead
	SeedLen        = 64 // each hole seed: 512 bits, two 256-bit halves
	maxFrame       = 8192
	ModeTransfer   = "transfer"
	ModeControl    = "control"
	protoVersion   = 1
	alpn           = "ssh-vault/1"
	sessionIDBytes = 16
)

var suite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA512)

func knockPrologue(nonce []byte) []byte {
	return append([]byte("ssh-vault gate v1\x00"), nonce...)
}

// An X25519 public key always has its top bit clear, which would be a tell
// in a packet meant to look random. The sender sets that bit at random and
// the receiver clears it; X25519 ignores the bit anyway (RFC 7748).
func hideTopBit(b []byte) {
	var r [1]byte
	_, _ = rand.Read(r[:])
	b[31] |= r[0] & 0x80
}

func clearTopBit(b []byte) { b[31] &= 0x7f }

// buildKnock makes a client's knock for the given code key, carrying the
// fingerprint of the client's fresh QUIC certificate.
func buildKnock(key [32]byte, clientFP [32]byte) ([]byte, *noise.HandshakeState, error) {
	nonce := make([]byte, knockNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite, Random: rand.Reader, Pattern: noise.HandshakeNN,
		Initiator: true, Prologue: knockPrologue(nonce),
		PresharedKey: key[:], PresharedKeyPlacement: 0,
	})
	if err != nil {
		return nil, nil, err
	}
	payload := make([]byte, knockPayload)
	payload[0] = protoVersion
	copy(payload[1:33], clientFP[:])
	msg, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, nil, err
	}
	hideTopBit(msg)
	knock := append(nonce, msg...)
	if len(knock) != KnockSize {
		return nil, nil, fmt.Errorf("knock is %d bytes", len(knock))
	}
	return knock, hs, nil
}

// openKnock tries a knock against one waiting code. ok is false for any
// knock that wasn't made with this code.
func openKnock(knock []byte, key [32]byte) (hs *noise.HandshakeState, clientFP [32]byte, ok bool) {
	if len(knock) != KnockSize {
		return nil, clientFP, false
	}
	nonce := knock[:knockNonceLen]
	msg := append([]byte(nil), knock[knockNonceLen:]...)
	clearTopBit(msg)
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: suite, Random: rand.Reader, Pattern: noise.HandshakeNN,
		Initiator: false, Prologue: knockPrologue(nonce),
		PresharedKey: key[:], PresharedKeyPlacement: 0,
	})
	if err != nil {
		return nil, clientFP, false
	}
	payload, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil || len(payload) != knockPayload || payload[0] != protoVersion {
		return nil, clientFP, false
	}
	copy(clientFP[:], payload[1:33])
	return hs, clientFP, true
}

// hello is the host's answer inside the second handshake message.
type hello struct {
	Mode       string
	SessionID  [sessionIDBytes]byte
	HostFP     [32]byte
	KEMKey     []byte // ML-KEM-768 encapsulation key
	ClientName string
	HostName   string
}

func (h *hello) marshal() []byte {
	b := []byte{protoVersion, modeByte(h.Mode)}
	b = append(b, h.SessionID[:]...)
	b = append(b, h.HostFP[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(h.KEMKey)))
	b = append(b, h.KEMKey...)
	b = append(b, byte(len(h.ClientName)))
	b = append(b, h.ClientName...)
	b = append(b, byte(len(h.HostName)))
	b = append(b, h.HostName...)
	return b
}

func parseHello(b []byte) (*hello, error) {
	bad := errors.New("the host's answer was malformed")
	if len(b) < 2+sessionIDBytes+32+2 || b[0] != protoVersion {
		return nil, bad
	}
	h := &hello{Mode: modeName(b[1])}
	if h.Mode == "" {
		return nil, bad
	}
	p := b[2:]
	copy(h.SessionID[:], p[:sessionIDBytes])
	p = p[sessionIDBytes:]
	copy(h.HostFP[:], p[:32])
	p = p[32:]
	n := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) < n+1 {
		return nil, bad
	}
	h.KEMKey = append([]byte(nil), p[:n]...)
	p = p[n:]
	if len(p) < 1+int(p[0]) {
		return nil, bad
	}
	h.ClientName = string(p[1 : 1+int(p[0])])
	p = p[1+int(p[0]):]
	if len(p) < 1 || len(p) != 1+int(p[0]) {
		return nil, bad
	}
	h.HostName = string(p[1:])
	return h, nil
}

func modeByte(m string) byte {
	switch m {
	case ModeTransfer:
		return 1
	case ModeControl:
		return 2
	}
	return 0
}

func modeName(b byte) string {
	switch b {
	case 1:
		return ModeTransfer
	case 2:
		return ModeControl
	}
	return ""
}

// handshake is what both sides hold once the two Noise messages are done.
type handshake struct {
	c2h, h2c *noise.CipherState
	h        []byte // Noise handshake hash: the whole transcript
}

func (hk *handshake) secret() []byte {
	a, b := hk.c2h.UnsafeKey(), hk.h2c.UnsafeKey()
	return append(a[:], b[:]...)
}

// hostAnswer writes the host's answer to a knock that opened.
func hostAnswer(hs *noise.HandshakeState, h *hello) ([]byte, *handshake, error) {
	msg, cs1, cs2, err := hs.WriteMessage(nil, h.marshal())
	if err != nil {
		return nil, nil, err
	}
	if cs1 == nil || cs2 == nil {
		return nil, nil, errors.New("handshake did not finish")
	}
	hideTopBit(msg)
	return msg, &handshake{c2h: cs1, h2c: cs2, h: hs.ChannelBinding()}, nil
}

// clientRead reads the host's answer.
func clientRead(hs *noise.HandshakeState, msg []byte) (*hello, *handshake, error) {
	if len(msg) < 32+chacha20poly1305.Overhead {
		return nil, nil, errors.New("short answer")
	}
	m := append([]byte(nil), msg...)
	clearTopBit(m)
	payload, cs1, cs2, err := hs.ReadMessage(nil, m)
	if err != nil {
		return nil, nil, err
	}
	if cs1 == nil || cs2 == nil {
		return nil, nil, errors.New("handshake did not finish")
	}
	h, err := parseHello(payload)
	if err != nil {
		return nil, nil, err
	}
	return h, &handshake{c2h: cs1, h2c: cs2, h: hs.ChannelBinding()}, nil
}

// pairing holds the post-quantum keys that protect the seed exchange.
type pairing struct {
	c2h, h2c   [32]byte
	transcript []byte
	kemSecret  []byte
}

func derivePairing(hk *handshake, kemCT, kemSecret []byte) *pairing {
	sec := append(hk.secret(), kemSecret...)
	r := hkdf.New(sha512.New, sec, hk.h, []byte("ssh-vault pairing v1"))
	p := &pairing{kemSecret: append([]byte(nil), kemSecret...)}
	_, _ = io.ReadFull(r, p.c2h[:])
	_, _ = io.ReadFull(r, p.h2c[:])
	ct := sha512.Sum512(kemCT)
	p.transcript = append(append([]byte(nil), hk.h...), ct[:]...)
	wipe(sec)
	return p
}

func sealFrame(key [32]byte, n byte, plain []byte) []byte {
	aead, _ := chacha20poly1305.New(key[:])
	var nonce [chacha20poly1305.NonceSize]byte
	nonce[0] = n
	return aead.Seal(nil, nonce[:], plain, []byte("ssh-vault seeds v1"))
}

func openFrame(key [32]byte, n byte, ct []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(key[:])
	var nonce [chacha20poly1305.NonceSize]byte
	nonce[0] = n
	p, err := aead.Open(nil, nonce[:], ct, []byte("ssh-vault seeds v1"))
	if err != nil {
		return nil, errors.New("pairing failed: the other side's keys didn't match")
	}
	return p, nil
}

func writeFrame(w io.Writer, b []byte) error {
	if len(b) > maxFrame {
		return errors.New("frame too large")
	}
	buf := binary.BigEndian.AppendUint16(nil, uint16(len(b)))
	_, err := w.Write(append(buf, b...))
	return err
}

func readFrame(r io.Reader) ([]byte, error) {
	var l [2]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n > maxFrame {
		return nil, errors.New("frame too large")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// rootChains makes the hole-3 chain codes for both directions from the
// three exchanges and all the seeds, bound to the mode, session and client.
func rootChains(hk *handshake, p *pairing, holes []byte, mode string, sid [sessionIDBytes]byte, client string) (c2h, h2c [32]byte) {
	ikm := append(hk.secret(), p.kemSecret...)
	ikm = append(ikm, holes...)
	info := "ssh-vault root v1|" + mode + "|" + hex.EncodeToString(sid[:]) + "|" + client
	r := hkdf.New(sha512.New, ikm, hk.h, []byte(info))
	root := make([]byte, 64)
	_, _ = io.ReadFull(r, root)
	m := hmac.New(sha512.New, root)
	m.Write([]byte("c2h"))
	copy(c2h[:], m.Sum(nil))
	m = hmac.New(sha512.New, root)
	m.Write([]byte("h2c"))
	copy(h2c[:], m.Sum(nil))
	wipe(root)
	wipe(ikm)
	return
}

func newKEM() (*mlkem.DecapsulationKey768, error) { return mlkem.GenerateKey768() }

func randomSeed() ([]byte, error) {
	b := make([]byte, SeedLen)
	_, err := rand.Read(b)
	return b, err
}
