// Package auth implements local accounts (argon2id + TOTP), sessions,
// API tokens and OIDC login.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// argon2id parameters (OWASP: >= 19 MiB, t>=2). We use 64 MiB, t=3, p=2.
const (
	argonMemory  = 64 * 1024
	argonTime    = 3
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16
)

func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// dummyHash is verified against when the user does not exist so that
// response timing does not reveal valid usernames.
var dummyHash, _ = HashPassword("netventory-dummy-password-for-timing")

func VerifyPassword(encoded, pw string) bool {
	if encoded == "" {
		verify(dummyHash, pw)
		return false
	}
	return verify(encoded, pw)
}

func verify(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	if m > 1024*1024 || t > 20 || p == 0 { // refuse absurd parameters
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want))) //nolint:gosec // G115: len(want) is a decoded hash length, far below 2^32
	return subtle.ConstantTimeCompare(got, want) == 1
}

var ErrWeakPassword = errors.New("weak password")

// common contains frequently used passwords; real protection comes from the
// minimum length of 12 characters.
var common = map[string]bool{}

func init() {
	for _, p := range strings.Fields(`123456789012 password1234 passwort1234 qwertzuiop12 qwertyuiop12 administrator
		adminadmin12 changeme1234 welcome12345 willkommen12 letmein12345 iloveyou1234 netventory12
		netventory123 netventory2026 sommer2026!! winter2026!! passwordpassword 111111111111 000000000000
		abcdefghijkl abc123456789 Passw0rd1234 P@ssw0rd1234 hallo1234567 geheim123456`) {
		common[strings.ToLower(p)] = true
	}
}

// CheckPasswordPolicy enforces length and rejects trivially guessable values.
func CheckPasswordPolicy(pw, username string) error {
	n := utf8.RuneCountInString(pw)
	switch {
	case n < 12:
		return fmt.Errorf("%w: at least 12 characters required", ErrWeakPassword)
	case n > 256:
		return fmt.Errorf("%w: at most 256 characters", ErrWeakPassword)
	case common[strings.ToLower(pw)]:
		return fmt.Errorf("%w: this password is too common", ErrWeakPassword)
	case username != "" && strings.Contains(strings.ToLower(pw), strings.ToLower(username)):
		return fmt.Errorf("%w: must not contain the username", ErrWeakPassword)
	}
	distinct := map[rune]bool{}
	for _, r := range pw {
		distinct[r] = true
	}
	if len(distinct) < 5 {
		return fmt.Errorf("%w: too few distinct characters", ErrWeakPassword)
	}
	return nil
}
