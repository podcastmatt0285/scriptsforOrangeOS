package totp

import (
	"encoding/base32"
	"testing"
	"time"
)

// RFC 6238 appendix B, SHA-1 key "12345678901234567890" (8-digit values,
// last 6 digits used here).
func TestRFC6238(t *testing.T) {
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		got, err := Code(secret, time.Unix(ts, 0))
		if err != nil || got != want {
			t.Fatalf("t=%d got %s want %s (%v)", ts, got, want, err)
		}
		if !Verify(secret, want, time.Unix(ts+30, 0)) {
			t.Fatalf("t=%d previous step rejected", ts)
		}
		if Verify(secret, want, time.Unix(ts+90, 0)) {
			t.Fatalf("t=%d code accepted three steps later", ts)
		}
	}
}

func TestNewSecret(t *testing.T) {
	s, err := NewSecret()
	if err != nil || len(s) != 16 || !Usable(s) {
		t.Fatalf("bad secret %q %v", s, err)
	}
	// The bash last-resort secret has a 1 in it, which isn't base32; bash
	// then fell back to "TOTP engine unavailable", and so does Go.
	if Usable("ORANGEVAULT5122FA") {
		t.Fatal("invalid secret reported usable")
	}
}
