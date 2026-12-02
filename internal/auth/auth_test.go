package auth

import (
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
