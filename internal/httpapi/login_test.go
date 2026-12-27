package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netventory/internal/auth"
	"netventory/internal/config"
)

const loginPassword = "blue-Coffee-Mountain-42" //nolint:gosec // G101: test value

// loginServer has one local admin, "chef".
func loginServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := testServer(t)
	fresh := New(&config.Config{SessionIdle: time.Hour, SessionMax: time.Hour}, s.db, nil, nil, nil)
	hash, err := auth.HashPassword(loginPassword)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := s.db.QueryRow(context.Background(), `INSERT INTO users(username, password_hash, role) VALUES ('chef',$1,'admin') RETURNING id::text`, hash).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return fresh, id
}

// tryLogin returns "ok" or the error code of a sign-in from ip.
func tryLogin(t *testing.T, s *Server, ip, username, password string) string {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxIP, ip)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/auth/login",
		strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)))
	r.Header.Set("Content-Type", "application/json")
	return answerCode(t, s.login(httptest.NewRecorder(), r))
}

func answerCode(t *testing.T, err error) string {
	t.Helper()
	var ae *apiError
	switch {
	case err == nil:
		return "ok"
	case errors.As(err, &ae):
		return ae.Code
	}
	t.Fatal(err)
	return ""
}

// Knowing a username must not be enough to keep its owner out.
func TestDBLoginNoRemoteLockout(t *testing.T) {
	s, _ := loginServer(t)
	for i := range 8 {
		tryLogin(t, s, "203.0.113.9", "chef", "wrong")
		tryLogin(t, s, fmt.Sprintf("198.51.100.%d", i), "chef", "wrong")
	}
	if got := tryLogin(t, s, "192.0.2.1", "chef", loginPassword); got != "ok" {
		t.Errorf("owner from another network: %s", got)
	}
}

func TestDBLoginLimitPerNetwork(t *testing.T) {
	s, _ := loginServer(t)
	for i := range 5 {
		if got := tryLogin(t, s, "203.0.113.9", "chef", "wrong"); got != "invalid_credentials" {
			t.Fatalf("attempt %d: %s", i+1, got)
		}
	}
	// The network has used up its attempts, whatever the spelling, and the
	// right password does not get through either.
	for _, name := range []string{"chef", "CHEF"} {
		if got := tryLogin(t, s, "203.0.113.9", name, loginPassword); got != "rate_limited" {
			t.Errorf("sixth attempt as %s: %s", name, got)
		}
	}
	// Unknown names answer the same way, so the limit does not tell them apart.
	for i := range 6 {
		want := "invalid_credentials"
		if i == 5 {
			want = "rate_limited"
		}
		if got := tryLogin(t, s, "203.0.113.10", "nobody", "wrong"); got != want {
			t.Errorf("unknown name, attempt %d: %s, want %s", i+1, got, want)
		}
	}
	// One host owns a whole IPv6 /64: a new address is not a new network.
	for i := range 5 {
		tryLogin(t, s, fmt.Sprintf("2001:db8:1:2::%d", i+1), "chef", "wrong")
	}
	if got := tryLogin(t, s, "2001:db8:1:2::ffff", "chef", loginPassword); got != "rate_limited" {
		t.Errorf("same /64: %s", got)
	}
	if got := tryLogin(t, s, "2001:db8:1:3::1", "chef", loginPassword); got != "ok" {
		t.Errorf("other /64: %s", got)
	}
}

// Wrong codes still lock the account; wrong passwords neither count toward
// that lock nor end the owner's pending sign-in.
func TestDBLoginCodeLock(t *testing.T) {
	s, id := loginServer(t)
	mustExec(t, s, `UPDATE users SET totp_enabled=true`)
	if got := tryLogin(t, s, "192.0.2.1", "chef", loginPassword); got != "ok" {
		t.Fatalf("password: %s", got)
	}
	for i := range 8 {
		tryLogin(t, s, fmt.Sprintf("198.51.100.%d", i), "chef", "wrong")
	}
	state := func() (failed, pending int, locked bool) {
		t.Helper()
		if err := s.db.QueryRow(context.Background(), `SELECT failed_logins, COALESCE(locked_until > now(), false),
			(SELECT count(*) FROM sessions WHERE user_id=u.id AND mfa_pending) FROM users u WHERE id=$1`, id).Scan(&failed, &locked, &pending); err != nil {
			t.Fatal(err)
		}
		return
	}
	if failed, pending, locked := state(); failed != 0 || pending != 1 || locked {
		t.Fatalf("after wrong passwords: %d failed, %d pending, locked %v", failed, pending, locked)
	}
	for i := range 5 {
		ctx := context.WithValue(context.Background(), ctxIP, "192.0.2.1")
		ctx = context.WithValue(ctx, ctxPrincipal, &Principal{UserID: id, Username: "chef", MFAPending: true})
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/auth/totp", strings.NewReader(`{"code":"000000"}`))
		r.Header.Set("Content-Type", "application/json")
		want := "invalid_code"
		if i == 4 {
			want = "login_locked"
		}
		if got := answerCode(t, s.loginTOTP(httptest.NewRecorder(), r)); got != want {
			t.Errorf("code %d: %s, want %s", i+1, got, want)
		}
	}
	if failed, pending, locked := state(); failed != 5 || pending != 0 || !locked {
		t.Errorf("after wrong codes: %d failed, %d pending, locked %v", failed, pending, locked)
	}
	if got := tryLogin(t, s, "192.0.2.1", "chef", loginPassword); got != "invalid_credentials" {
		t.Errorf("right password during the lock: %s", got)
	}
}
