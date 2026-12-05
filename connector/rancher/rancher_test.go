package rancher

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

var fixtures = map[string]string{
	"/v3/settings/server-version": `{"value":"v2.12.3"}`,
	"/v3/clusters": `{"data":[{"id":"local","name":"local","state":"active","provider":"rke2","version":{"gitVersion":"v1.33.4+rke2r1"}},
		{"id":"c-old","name":"old","state":"unavailable"}]}`,
	"/k8s/clusters/local/api/v1/nodes": `{"items":[{"metadata":{"name":"k8s-1","labels":{"node-role.kubernetes.io/control-plane":"true"}},
		"status":{"addresses":[{"type":"InternalIP","address":"10.0.5.11"},{"type":"Hostname","address":"k8s-1"}],
		"nodeInfo":{"systemUUID":"4c4c4544-0042-3510-8051-b4c04f4e4d32","osImage":"Ubuntu 24.04 LTS"},
		"conditions":[{"type":"Ready","status":"True"}]}}]}`,
	"/k8s/clusters/local/apis/apps/v1/deployments": `{"items":[
		{"metadata":{"name":"shop-web","namespace":"shop","labels":{"app.kubernetes.io/part-of":"shop"}},"spec":{"replicas":2,"template":{"spec":{"containers":[{"name":"web","image":"ghcr.io/acme/shop:1.4"}]}}},"status":{"readyReplicas":2}},
		{"metadata":{"name":"shop-api","namespace":"shop","labels":{"app.kubernetes.io/part-of":"shop"}},"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"api","image":"ghcr.io/acme/api:2.0"}]}}},"status":{"readyReplicas":0}},
		{"metadata":{"name":"wiki","namespace":"tools"},"spec":{"template":{"spec":{"containers":[{"name":"wiki","image":"wiki:3"}]}}},"status":{"readyReplicas":1}},
		{"metadata":{"name":"coredns","namespace":"kube-system"},"spec":{"replicas":2},"status":{"readyReplicas":2}}]}`,
	"/k8s/clusters/local/apis/apps/v1/statefulsets": `{"items":[{"metadata":{"name":"shop-db","namespace":"shop","labels":{"app.kubernetes.io/part-of":"shop"}},"spec":{"replicas":1},"status":{"readyReplicas":1}}]}`,
	"/k8s/clusters/local/apis/apps/v1/daemonsets":   `{"items":[]}`,
	"/k8s/clusters/local/apis/velero.io/v1/backups": `{"items":[{"metadata":{"name":"nightly-1"},"spec":{"includedNamespaces":["tools"]},
		"status":{"phase":"Failed","startTimestamp":"2026-12-01T02:00:00Z","failureReason":"disk full"}}]}`,
	"/k8s/clusters/local/apis/velero.io/v1/schedules": `{"items":[]}`,
	"/k8s/clusters/local/apis/networking.k8s.io/v1/ingresses": `{"items":[{"metadata":{"name":"shop","namespace":"shop","labels":{"app.kubernetes.io/part-of":"shop"}},
		"spec":{"tls":[{"hosts":["shop.example.com"]}],"rules":[{"host":"shop.example.com"}]}}]}`,
	"/k8s/clusters/local/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports": `{"items":[
		{"metadata":{"name":"replicaset-shop-web-7c9d","namespace":"shop","labels":{"trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"shop-web-7c9d5b6f8","trivy-operator.resource.namespace":"shop"}},
		 "report":{"registry":{"server":"ghcr.io"},"artifact":{"repository":"acme/shop","tag":"1.4"},"vulnerabilities":[{"vulnerabilityID":"CVE-2026-1111","resource":"openssl","installedVersion":"3.0.1","fixedVersion":"3.0.9","severity":"CRITICAL","score":9.8,"title":"bad"}]}},
		{"metadata":{"name":"replicaset-coredns-5d","namespace":"kube-system","labels":{"trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"coredns-5d78c9869d","trivy-operator.resource.namespace":"kube-system"}},
		 "report":{"artifact":{"repository":"rancher/coredns","tag":"1.12"},"vulnerabilities":[{"vulnerabilityID":"CVE-2026-2222","resource":"stdlib","severity":"HIGH"}]}}]}`,
}

func testClient(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-abc:secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := fixtures[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := New(connector.Config{BaseURL: srv.URL, VerifyTLS: true, Secret: map[string]string{"token": "token-abc:secret"}})
	if err != nil {
		t.Fatal(err)
	}
	return c.(*Client)
}

func byExt(recs []connector.Record) map[string]connector.Record {
	m := map[string]connector.Record{}
	for _, r := range recs {
		m[r.ExternalID] = r
	}
	return m
}

func TestInventory(t *testing.T) {
	recs, err := testClient(t).Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := byExt(recs)
	if len(recs) != 5 { // 2 clusters, 1 node, apps shop + tools
		t.Fatalf("got %d records: %v", len(recs), m)
	}
	cl := m["cluster/local"]
	if cl.Type != "cluster" || cl.OSVersion != "v1.33.4+rke2r1" || len(cl.Relations) != 1 || cl.Relations[0].TargetExternalID != "node/local/k8s-1" {
		t.Errorf("cluster: %+v", cl)
	}
	n := m["node/local/k8s-1"]
	if n.BIOSUUID == "" || len(n.IPs) != 1 || n.Attributes["roles"] != "control-plane" {
		t.Errorf("node: %+v", n)
	}
	shop := m["app/local/shop/shop"]
	if shop.Type != "application" || shop.AppURL != "https://shop.example.com" || shop.Environment != "local" || shop.Attributes["replicas"] != "3/4" {
		t.Errorf("shop: %+v", shop)
	}
	if _, ok := m["app/local/tools/tools"]; !ok {
		t.Errorf("namespace fallback app missing")
	}
	if _, ok := m["app/local/kube-system/kube-system"]; ok {
		t.Errorf("platform namespace must be excluded")
	}
}

func TestStatusAndVulns(t *testing.T) {
	c := testClient(t)
	sts, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sts {
		if s.ExternalID == "app/local/shop/shop" && s.State != "warn" {
			t.Errorf("shop status %s", s.State)
		}
		if s.ExternalID == "app/local/tools/tools" && (s.State != "crit" || s.Details["backup"].(backupInfo).Reason != "disk full") {
			t.Errorf("tools backup status %s %+v", s.State, s.Details["backup"])
		}
		if s.ExternalID == "app/local/shop/shop" && s.Details["backup"].(backupInfo).State != "missing" {
			t.Errorf("shop backup %+v", s.Details["backup"])
		}
		if s.ExternalID == "cluster/c-old" && s.State != "crit" {
			t.Errorf("old cluster status %s", s.State)
		}
	}
	vs, err := c.Vulnerabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 2 {
		t.Fatalf("got %d vulns", len(vs))
	}
	if vs[0].ExternalID != "app/local/shop/shop" || vs[0].Target != "ghcr.io/acme/shop:1.4" || vs[0].CVSS != 9.8 || vs[0].FixedVersion != "3.0.9" {
		t.Errorf("shop vuln: %+v", vs[0])
	}
	if vs[1].ExternalID != "cluster/local" {
		t.Errorf("platform finding should belong to the cluster: %+v", vs[1])
	}
}
