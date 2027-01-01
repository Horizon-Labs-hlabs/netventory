// Package iristest is a stand-in for an IRIS 3 server in tests. Its answers
// follow DFIR-IRIS 3.0.0 as far as the export uses it.
package iristest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const Key = "test-key"

type Obj = map[string]any

// Server keeps the registry in memory. Lock it to look at or change data
// while requests may run.
type Server struct {
	sync.Mutex
	*httptest.Server
	Assets   map[int]Obj
	Findings map[int][]Obj // by asset
	Vulns    []Obj
	Calls    []string // "METHOD path" of every request
	// Fail may answer a request itself (status other than 0).
	Fail func(r *http.Request) int
	next int
}

// Types of the stand-in, a part of what IRIS ships.
var Types = []string{"Account", "Firewall", "Linux - Server", "Windows - Server", "Switch"}

func New(t *testing.T) *Server {
	t.Helper()
	s := &Server{Assets: map[int]Obj{}, Findings: map[int][]Obj{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// Writes returns the requests that changed something, and forgets all calls.
func (s *Server) Writes() []string {
	s.Lock()
	defer s.Unlock()
	var out []string
	for _, c := range s.Calls {
		if !strings.HasPrefix(c, "GET ") {
			out = append(out, c)
		}
	}
	s.Calls = nil
	return out
}

// ByName returns a copy of the only entry with this name.
func (s *Server) ByName(t *testing.T, name string) Obj {
	t.Helper()
	s.Lock()
	defer s.Unlock()
	var found Obj
	for _, a := range s.Assets {
		if a["name"] == name {
			if found != nil {
				t.Fatalf("two entries named %q", name)
			}
			found = Obj{}
			for k, v := range a {
				found[k] = v
			}
		}
	}
	if found == nil {
		t.Fatalf("no entry named %q", name)
	}
	return found
}

// Add puts an entry into the registry, as an analyst would.
func (s *Server) Add(a Obj) int {
	s.Lock()
	defer s.Unlock()
	return s.add(a)
}

func (s *Server) add(a Obj) int {
	s.next++
	for _, k := range []string{"description", "owner", "location", "tags", "ip", "domain", "environment"} {
		if _, ok := a[k]; !ok {
			a[k] = nil
		}
	}
	if _, ok := a["criticality"]; !ok {
		a["criticality"] = "unknown"
	}
	if _, ok := a["is_active"]; !ok {
		a["is_active"] = true
	}
	a["managed_asset_id"] = s.next
	s.Assets[s.next] = a
	return s.next
}

// Set changes fields of an entry, as an analyst would.
func (s *Server) Set(id int, fields Obj) {
	s.Lock()
	defer s.Unlock()
	for k, v := range fields {
		s.Assets[id][k] = v
	}
}

func num(v any) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	}
	return 0
}

func norm(v any) string { return strings.ToLower(strings.Join(strings.Fields(fmt.Sprint(v)), " ")) }

func (s *Server) taken(a Obj, self int) bool {
	for id, b := range s.Assets {
		if id != self && norm(a["name"]) == norm(b["name"]) && num(a["client_id"]) == num(b["client_id"]) && num(a["asset_type_id"]) == num(b["asset_type_id"]) {
			return true
		}
	}
	return false
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.Lock()
	defer s.Unlock()
	s.Calls = append(s.Calls, r.Method+" "+r.URL.Path)
	send := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	bad := func(msg string) { send(400, Obj{"message": msg}) }
	if s.Fail != nil {
		if code := s.Fail(r); code != 0 {
			send(code, Obj{"message": "made to fail"})
			return
		}
	}
	if r.Header.Get("Authorization") != "Bearer "+Key {
		send(401, Obj{"message": "Unauthorized"})
		return
	}
	body := Obj{}
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			bad("Invalid JSON")
			return
		}
	}
	page := func(all []Obj) {
		n, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		from, to := min((n-1)*per, len(all)), min(n*per, len(all))
		var next any
		if to < len(all) {
			next = n + 1
		}
		send(200, Obj{"total": len(all), "data": all[from:to], "next_page": next})
	}
	p := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v2/"), "/")
	switch {
	case r.URL.Path == "/api/v2/versions":
		send(200, Obj{"iris_current": "v3.0.0", "api_current": "2.1.0"})
	case r.URL.Path == "/api/v2/manage/customers":
		page([]Obj{{"customer_id": 1, "customer_name": "Example"}, {"customer_id": 2, "customer_name": "Other"}})
	case r.URL.Path == "/api/v2/manage/case-objects/asset-types":
		var l []Obj
		for i, n := range Types {
			l = append(l, Obj{"asset_id": i + 1, "asset_name": n})
		}
		page(l)
	case r.URL.Path == "/api/v2/manage/vulnerabilities/lookup":
		for _, v := range s.Vulns {
			if v["identifier"] == strings.ToUpper(r.URL.Query().Get("identifier")) {
				send(200, v)
				return
			}
		}
		send(200, nil)
	case r.URL.Path == "/api/v2/manage/vulnerabilities":
		id := strings.ToUpper(fmt.Sprint(body["identifier"]))
		if slices.ContainsFunc(s.Vulns, func(v Obj) bool { return v["identifier"] == id }) {
			bad(id + " is already in the catalogue")
			return
		}
		body["identifier"], body["vulnerability_id"] = id, len(s.Vulns)+1
		s.Vulns = append(s.Vulns, body)
		send(201, body)
	case len(p) >= 2 && p[0] == "manage" && p[1] == "managed-assets":
		s.registry(r, p[2:], body, send, bad, page)
	default:
		send(404, Obj{"message": "Resource not found"})
	}
}

func (s *Server) registry(r *http.Request, p []string, body Obj, send func(int, any), bad func(string), page func([]Obj)) {
	if len(p) == 0 {
		if r.Method == http.MethodPost {
			if s.taken(body, 0) {
				bad("An asset with this name and type already exists for this customer")
				return
			}
			send(201, s.Assets[s.add(body)])
			return
		}
		client, _ := strconv.Atoi(r.URL.Query().Get("client_id"))
		var l []Obj
		for id := 1; id <= s.next; id++ {
			a := s.Assets[id]
			if a != nil && num(a["client_id"]) == client && strings.Contains(strings.ToLower(fmt.Sprint(a["name"])), strings.ToLower(r.URL.Query().Get("search"))) {
				l = append(l, a)
			}
		}
		page(l)
		return
	}
	id, _ := strconv.Atoi(p[0])
	a := s.Assets[id]
	if a == nil {
		send(404, nil)
		return
	}
	if len(p) == 1 {
		if r.Method == http.MethodPut {
			next := Obj{}
			for k, v := range a {
				next[k] = v
			}
			for k, v := range body {
				if k != "client_id" && k != "asset_type_id" { // IRIS ignores them
					next[k] = v
				}
			}
			if s.taken(next, id) {
				bad("An asset with this name and type already exists for this customer")
				return
			}
			s.Assets[id] = next
			a = next
		}
		send(200, a)
		return
	}
	if len(p) == 2 {
		if r.Method == http.MethodGet {
			send(200, Obj{"findings": append([]Obj{}, s.Findings[id]...), "from_cases": []any{}})
			return
		}
		n := num(body["vulnerability_id"])
		if n < 1 || n > len(s.Vulns) {
			bad("unknown vulnerability")
			return
		}
		v := s.Vulns[n-1]
		for _, f := range s.Findings[id] {
			if f["vulnerability_id"] == n {
				bad(fmt.Sprint(v["identifier"]) + " is already recorded on this asset")
				return
			}
		}
		s.next++
		body["finding_id"], body["vulnerability_id"] = s.next, n
		body["vulnerability"] = Obj{"vulnerability_id": n, "identifier": v["identifier"]}
		s.Findings[id] = append(s.Findings[id], body)
		send(201, body)
		return
	}
	fid, _ := strconv.Atoi(p[2])
	for _, f := range s.Findings[id] {
		if f["finding_id"] == fid {
			st := body["remediation_status"]
			if (st == "risk-accepted" || st == "false-positive") && body["status_reason"] == nil {
				bad("status_reason is required")
				return
			}
			for k, v := range body {
				f[k] = v
			}
			send(200, f)
			return
		}
	}
	send(404, nil)
}
