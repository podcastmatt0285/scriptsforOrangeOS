// Package totp is the startup code of the bash version (RFC 6238: SHA-1,
// 30-second steps, 6 digits), done natively instead of through oathtool
// or python3. The design's phase 2 replaces it with the Door 1 passphrase.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NewSecret returns a 16-character base32 secret (80 bits), the same shape
// as the bash `head -c 20 /dev/urandom | base32 | head -c 16`.
func NewSecret() (string, error) {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

func decode(secret string) ([]byte, error) {
	s := strings.ToUpper(strings.Join(strings.Fields(secret), ""))
	s = strings.TrimRight(s, "=")
	if s == "" {
		return nil, errors.New("empty secret")
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s)
}

// Code returns the 6-digit code for the 30-second step containing t.
func Code(secret string, t time.Time) (string, error) {
	key, err := decode(secret)
	if err != nil {
		return "", err
	}
	return codeAt(key, uint64(t.Unix())/30), nil
}

func codeAt(key []byte, step uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], step)
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	h := m.Sum(nil)
	o := h[len(h)-1] & 0x0f
	v := binary.BigEndian.Uint32(h[o:o+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1000000)
}

// Verify checks a typed code against the current step and its neighbours
// (one step each way), so a phone clock a few seconds off still works.
func Verify(secret, code string, t time.Time) bool {
	key, err := decode(secret)
	if err != nil {
		return false
	}
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	step := uint64(t.Unix()) / 30
	ok := 0
	for _, s := range []uint64{step - 1, step, step + 1} {
		ok |= subtle.ConstantTimeCompare([]byte(codeAt(key, s)), []byte(code))
	}
	return ok == 1
}

// Usable reports whether a stored secret can produce codes.
func Usable(secret string) bool {
	_, err := decode(secret)
	return err == nil
}
