package connector

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPClientDialHook(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:3128")
	denied := errors.New("denied")
	var dialed string
	hc, err := HTTPClient(Config{VerifyTLS: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		dialed = addr
		return nil, denied
	}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	resp, err := hc.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, denied) || dialed != srv.Listener.Addr().String() {
		t.Fatalf("dial hook not used for the target (err %v, dialed %q); a proxy must not bypass it", err, dialed)
	}
}

func TestDoJSONRedactsQueryInTransportErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // connection refused
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/admin/api.php?action=get&auth=s3cret", nil)
	err := DoJSON(http.DefaultClient, req, nil)
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "auth=") {
		t.Fatalf("credential in error: %v", err)
	}
	if !strings.Contains(err.Error(), "/admin/api.php") {
		t.Fatalf("path should stay in the error: %v", err)
	}
	var oe *net.OpError
	if !errors.As(err, &oe) {
		t.Fatalf("cause lost: %#v", err)
	}
}

func TestDoJSONKeepsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:1/x?auth=s3cret", nil)
	err := DoJSON(http.DefaultClient, req, nil)
	if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("got %v", err)
	}
}
