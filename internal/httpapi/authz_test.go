package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMFAEnrollPath(t *testing.T) {
	for _, c := range []struct {
		path  string
		token bool
		want  bool
	}{
		{"/api/me/totp/setup", false, true},
		{"/api/me/password", false, true},
		{"/api/auth/logout", false, true},
		{"/api/merge-candidates", false, false}, // was let through by a bare "/api/me" prefix
		{"/api/merge-candidates/x", false, false},
		{"/api/meta", false, false},
		{"/api/assets", false, false},
		{"/api/me/totp/setup", true, false},
		{"/api/auth/me", true, true},
	} {
		if got := mfaEnrollPath(c.path, c.token); got != c.want {
			t.Errorf("mfaEnrollPath(%q, token=%v) = %v, want %v", c.path, c.token, got, c.want)
		}
	}
}

func TestSessionOnly(t *testing.T) {
	called := false
	h := sessionOnly(func(http.ResponseWriter, *http.Request) error { called = true; return nil })
	run := func(p *Principal) error {
		called = false
		ctx := context.WithValue(context.Background(), ctxPrincipal, p)
		r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/users", nil)
		return h(httptest.NewRecorder(), r)
	}
	if err := run(&Principal{Role: "admin", TokenScope: "write"}); err == nil || called {
		t.Fatal("token must be refused")
	}
	if err := run(&Principal{Role: "admin"}); err != nil || !called {
		t.Fatalf("session must pass: %v", err)
	}
}
