package iris_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netventory/internal/iris"
	"netventory/internal/iris/iristest"
)

func client(t *testing.T, url, key string) *iris.Client {
	t.Helper()
	c, err := iris.New(iris.Config{BaseURL: url, VerifyTLS: true, APIKey: key, Backoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPages(t *testing.T) {
	s := iristest.New(t)
	for i := range 230 {
		s.Add(iristest.Obj{"name": strings.Repeat("x", i+1), "client_id": 1, "asset_type_id": 1})
	}
	l, err := client(t, s.URL, iristest.Key).Assets(context.Background(), 1)
	if err != nil || len(l) != 230 {
		t.Fatalf("%d entries, %v", len(l), err)
	}
	if l[0].Owner != "" || !l[0].Active {
		t.Errorf("null and bool are read wrongly: %+v", l[0])
	}
}

func TestRetries(t *testing.T) {
	s := iristest.New(t)
	ctx := context.Background()
	c := client(t, s.URL, iristest.Key)
	for _, x := range []struct {
		method string
		status int
		want   int // requests
	}{{"GET", 503, 4}, {"GET", 429, 4}, {"GET", 500, 4}, {"GET", 404, 1}, {"POST", 429, 4}, {"POST", 500, 1}, {"GET", 401, 1}} {
		n := 0
		s.Fail = func(*http.Request) int { n++; return x.status }
		var err error
		if x.method == "GET" {
			_, err = c.Asset(ctx, 1)
		} else {
			_, err = c.CreateAsset(ctx, map[string]any{"name": "a"})
		}
		if !iris.IsStatus(err, x.status) || n != x.want {
			t.Errorf("%s %d: %d requests, want %d (%v)", x.method, x.status, n, x.want, err)
		}
	}
	n := 0
	s.Fail = func(*http.Request) int {
		if n++; n < 3 {
			return 503
		}
		return 0
	}
	if _, err := c.Versions(ctx); err != nil {
		t.Errorf("a short outage must be survived: %v", err)
	}
}

// The key must not follow a redirect to another host.
func TestNoRedirect(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	s := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer s.Close()
	_, err := client(t, s.URL, "secret-key").Versions(context.Background())
	if err == nil || reached || !iris.Fatal(err) {
		t.Fatalf("reached=%v err=%v", reached, err)
	}
	if strings.Contains(err.Error(), "secret-key") {
		t.Error("the key is in the error text")
	}
}

func TestNotIRIS(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>login</html>")) }))
	defer s.Close()
	if _, err := client(t, s.URL, "k").Versions(context.Background()); err == nil || !strings.Contains(err.Error(), "IRIS 3") {
		t.Fatalf("got %v", err)
	}
	if _, err := iris.New(iris.Config{BaseURL: "https://user@iris", APIKey: "k"}); err == nil {
		t.Error("credentials in the address must be refused")
	}
}
