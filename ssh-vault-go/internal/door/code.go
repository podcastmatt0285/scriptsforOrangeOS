// Package door is the three-hole door: the silent UDP gate, the pairing
// that sets up the three holes, the record layer that carries every packet
// under its own key, and Door 2 (file transfer and OpenSSH inside).
//
// Building blocks, all well known: golang.org/x/crypto (Argon2id, HKDF,
// ChaCha20-Poly1305), Go's crypto/mlkem (ML-KEM-768) and crypto/ecdh
// (X25519), github.com/flynn/noise (the Noise handshake WireGuard is built
// on) and github.com/quic-go/quic-go (QUIC with TLS 1.3).
package door

import (
	"crypto/rand"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

// The session code is 20 characters of Crockford base32 (100 bits), shown in
// groups of four: 7KQ2-9XWM-4TPA-HC3R-YB6N.
const (
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	CodeLen      = 20
)

// ErrBadCode is returned for a code that isn't 20 valid characters.
var ErrBadCode = errors.New("the code should be 20 letters and digits, like 7KQ2-9XWM-4TPA-HC3R-YB6N")

// NewCode makes a fresh random code (normalised, without dashes).
func NewCode() (string, error) {
	var b [CodeLen]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	out := make([]byte, CodeLen)
	for i, v := range b {
		out[i] = codeAlphabet[v&31]
	}
	return string(out), nil
}

// FormatCode puts a dash after every four characters.
func FormatCode(code string) string {
	var sb strings.Builder
	for i, r := range code {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteRune(r)
	}
	return sb.String()
}

// NormalizeCode accepts what a person pastes or types: any case, dashes and
// spaces, and the letters Crockford base32 maps (O to 0, I and L to 1).
func NormalizeCode(s string) (string, error) {
	var out []byte
	for _, r := range strings.ToUpper(s) {
		switch {
		case r == '-' || r == ' ' || r == '\t':
			continue
		case r == 'O':
			r = '0'
		case r == 'I' || r == 'L':
			r = '1'
		}
		if r > 127 || strings.IndexRune(codeAlphabet, r) < 0 {
			return "", ErrBadCode
		}
		out = append(out, byte(r))
	}
	if len(out) != CodeLen {
		return "", ErrBadCode
	}
	return string(out), nil
}

// Argon2id cost for turning a code into the knock key. Each guess at a
// recorded knock costs one run; with 100 bits of code that's hopeless.
const (
	codeArgonTime = 2
	codeArgonMem  = 64 * 1024
	codeArgonPar  = 4
)

// CodeKey turns a normalised code into the 32-byte key for the knock.
func CodeKey(code string) [32]byte {
	var k [32]byte
	copy(k[:], argon2.IDKey([]byte(code), []byte("ssh-vault knock v1"), codeArgonTime, codeArgonMem, codeArgonPar, 32))
	return k
}
