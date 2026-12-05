package connector

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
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
