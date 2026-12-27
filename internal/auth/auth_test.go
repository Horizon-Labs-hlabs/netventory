package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestPasswordRoundtrip(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(h, "correct horse battery") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(h, "wrong horse battery") {
		t.Fatal("invalid password accepted")
	}
	if VerifyPassword("", "anything") {
		t.Fatal("empty hash must never verify")
	}
}

func TestPasswordPolicy(t *testing.T) {
	for _, bad := range []string{"short", "aaaaaaaaaaaaaaa", "Passw0rd1234", "maxmaxmax-secret"} {
		if CheckPasswordPolicy(bad, "maxmaxmax") == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
	if err := CheckPasswordPolicy("blue-Coffee-Mountain-42", "admin"); err != nil {
		t.Errorf("good password rejected: %v", err)
	}
}

// RFC 6238 Appendix B test vectors (SHA1, 8 digits -> last 6 digits).
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	vectors := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"}
	for ts, want := range vectors {
		if got := hotp(key, uint64(ts/30)); got != want { //nolint:gosec // G115: test vectors are positive
			t.Errorf("t=%d: got %s want %s", ts, got, want)
		}
	}
}

func TestTOTPReplay(t *testing.T) {
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	now := time.Unix(1111111109, 0)
	c, ok := VerifyTOTP(secret, "081804", now, 0)
	if !ok {
		t.Fatal("valid code rejected")
	}
	if _, ok := VerifyTOTP(secret, "081804", now, c); ok {
		t.Fatal("replayed code accepted")
	}
}

func TestLimiter(t *testing.T) {
	l := NewLimiter(time.Minute, 3)
	now := time.Unix(1e9, 0)
	l.now = func() time.Time { return now }
	for i := range 4 {
		if l.Allow("a") != (i < 3) {
			t.Fatalf("attempt %d", i)
		}
	}
	if !l.Allow("b") {
		t.Fatal("other keys are independent")
	}
	now = now.Add(time.Minute)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("one token per interval")
	}
	// A flood of keys neither grows without bound nor blocks new ones.
	l.max = 100
	for i := range 1000 {
		now = now.Add(time.Millisecond)
		if !l.Allow(fmt.Sprint("flood", i)) {
			t.Fatal("new key refused under flood")
		}
	}
	if len(l.entries) > 100 {
		t.Fatalf("%d entries", len(l.entries))
	}
}

func TestNetKey(t *testing.T) {
	if NetKey("2001:db8:1:2:3::4") != NetKey("2001:db8:1:2::9") || NetKey("2001:db8:1:2::9") == NetKey("2001:db8:1:3::9") {
		t.Fatal("IPv6 must be grouped by /64")
	}
	if NetKey("192.0.2.1") != "192.0.2.1" {
		t.Fatal("IPv4 stays as it is")
	}
}
