package checkmk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

const monitoringHosts = `{"value":[
 {"extensions":{"name":"web01.example.com","address":"10.0.1.5","alias":"Web server","labels":{"os":"linux","env":"prod"},
   "tags":{"agent":"cmk-agent","snmp_ds":"no-snmp"},"custom_variables":{"FILENAME":"/wato/dc1/linux/hosts.mk"}}},
 {"extensions":{"name":"sw-core","address":"10.0.0.2","alias":"sw-core","labels":{},
   "tags":{"agent":"no-agent","snmp_ds":"snmp-v2"},"custom_variables":{"FILENAME":"/wato/hosts.mk"}}}
]}`

func newTestClient(t *testing.T, hostConfig string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer automation secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/mysite/check_mk/api/1.0/domain-types/host/collections/all":
			_, _ = w.Write([]byte(monitoringHosts))
		case "/mysite/check_mk/api/1.0/domain-types/host_config/collections/all":
			_, _ = w.Write([]byte(hostConfig))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := New(connector.Config{BaseURL: srv.URL + "/mysite", VerifyTLS: true, Secret: map[string]string{"username": "automation", "secret": "secret"}})
	if err != nil {
		t.Fatal(err)
	}
	return c.(*Client)
}

// A read-only automation user sees hosts in monitoring but gets an empty
// list from the Setup API; the inventory must still contain every host.
func TestInventoryWithoutSetupPermission(t *testing.T) {
	recs, err := newTestClient(t, `{"value":[]}`).Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("got %d records, want 2", len(recs))
	}
	web, sw := recs[0], recs[1]
	if web.FQDN != "web01.example.com" || len(web.IPs) != 1 || web.IPs[0] != "10.0.1.5" {
		t.Errorf("web01: fqdn=%q ips=%v", web.FQDN, web.IPs)
	}
	if web.Attributes["folder"] != "/dc1/linux" || web.Attributes["alias"] != "Web server" || web.Type != "server" {
		t.Errorf("web01 attributes: %v type=%s", web.Attributes, web.Type)
	}
	if len(web.Labels) != 2 || web.Labels[0] != "env:prod" {
		t.Errorf("web01 labels: %v", web.Labels)
	}
	if sw.Type != "other" || sw.Attributes["monitoring"] != "snmp" || sw.Attributes["folder"] != "/" {
		t.Errorf("sw-core: type=%s attributes=%v", sw.Type, sw.Attributes)
	}
	if _, ok := sw.Attributes["alias"]; ok {
		t.Errorf("alias equal to the name must be dropped")
	}
}

func TestInventoryEnrichedFromSetup(t *testing.T) {
	cfg := `{"value":[{"id":"web01.example.com","extensions":{"folder":"/dc1/linux","attributes":{"ipaddress":"10.0.1.5","ipv6address":"2001:db8::5"}}}]}`
	recs, err := newTestClient(t, cfg).Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := recs[0].IPs; len(got) != 2 || got[1] != "2001:db8::5" {
		t.Errorf("IPs = %v, want IPv4 once plus IPv6", got)
	}
}

func TestFolderFromFilename(t *testing.T) {
	for in, want := range map[string]string{"/wato/hosts.mk": "/", "/wato/a/b/hosts.mk": "/a/b", "": "", "/etc/x.mk": ""} {
		if got := folderFromFilename(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
