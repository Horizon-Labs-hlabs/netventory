package pihole

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func TestParse(t *testing.T) {
	got := parse([]string{"192.168.1.10 nas.lan NAS.lan.", "fd00::5 v6.lan", "bogus", "10.0.0.1"}, []string{"files.lan,nas.lan", "x.lan,y.lan,300", "broken"})
	want := []connector.DNSRecord{
		{Name: "nas.lan", Type: "A", Value: "192.168.1.10"},
		{Name: "v6.lan", Type: "AAAA", Value: "fd00::5"},
		{Name: "files.lan", Type: "CNAME", Value: "nas.lan"},
		{Name: "x.lan", Type: "CNAME", Value: "y.lan"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: got %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestV6Session(t *testing.T) {
	loggedOut := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/api/auth" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"session":{"valid":true,"sid":"abc"}}`))
		case r.URL.Path == "/api/auth" && r.Method == http.MethodDelete:
			loggedOut = true
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("X-FTL-SID") != "abc":
			w.WriteHeader(http.StatusUnauthorized)
		case r.URL.Path == "/api/config/dns/hosts":
			_, _ = w.Write([]byte(`{"config":{"dns":{"hosts":["10.0.0.2 pve.lan"]}}}`))
		case r.URL.Path == "/api/config/dns/cnameRecords":
			_, _ = w.Write([]byte(`{"config":{"dns":{"cnameRecords":["proxmox.lan,pve.lan"]}}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, err := New(connector.Config{BaseURL: srv.URL + "/admin", VerifyTLS: true, Secret: map[string]string{"password": "pw"}})
	if err != nil {
		t.Fatal(err)
	}
	recs, err := c.(*Client).DNSRecords(context.Background())
	if err != nil || len(recs) != 2 || !loggedOut {
		t.Fatalf("recs=%v err=%v loggedOut=%v", recs, err, loggedOut)
	}
}
