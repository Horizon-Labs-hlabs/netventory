package engine

import (
	"slices"
	"strings"
	"testing"
)

func TestMatchWildcard(t *testing.T) {
	for _, c := range []struct {
		wildcard, name string
		want           bool
	}{
		{"*.example.com", "app.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "badexample.com", false},
		{"*.example.com", "app.example.com.evil.net", false},
		{"example.com", "example.com", false},
		{"*", "example.com", false},
	} {
		if got := MatchWildcard(c.wildcard, c.name); got != c.want {
			t.Errorf("MatchWildcard(%q, %q) = %v", c.wildcard, c.name, got)
		}
	}
}

func TestNormASMName(t *testing.T) {
	for in, want := range map[string]string{
		" App.Example.com. ": "app.example.com", "10.0.0.5": "", "localhost": "", "*.example.com": "", "a b.example.com": "",
		"app.example.com/x": "", "app.example.com:80": "", "": "", "xn--bcher-kva.example": "xn--bcher-kva.example",
	} {
		if got := NormASMName(in); got != want {
			t.Errorf("NormASMName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCleanText(t *testing.T) {
	for in, want := range map[string]string{
		"nginx\x00/1.25\r\n\tbeta ": "nginx /1.25 beta",
		"a\u202egnp.exe":            "agnp.exe", // bidi override
		"a\u200bb\xff":              "ab",
		"<script>alert(1)</script>": "<script>alert(1)</script>", // stored as text, escaped when shown
	} {
		if got := cleanText(in, 100); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanText(strings.Repeat("ä", 50), 10); got != strings.Repeat("ä", 10) {
		t.Errorf("limit counts runes: %q", got)
	}
}

func TestCleanASMService(t *testing.T) {
	if _, ok := cleanASMService(ASMService{Port: 70000}); ok {
		t.Error("invalid port accepted")
	}
	s, ok := cleanASMService(ASMService{Port: 443, Name: "HTTPS", HTTPStatus: 9999, Facts: []ASMFact{
		{"header", "Server", "nginx"}, {"header", "bad name", "x"}, {"cookie", "session", "secret-value"}, {"exec", "x", "y"},
		{"cert", "not_after", "not a date"}, {"software", "nginx", "1.25.3"}, {"software", "nginx", "1.25.4"}, {"software", "", "1"},
	}})
	if !ok || s.Name != "https" || s.HTTPStatus != 0 {
		t.Fatalf("service %+v", s)
	}
	want := []ASMFact{{"header", "server", "nginx"}, {"cookie", "session", ""}, {"software", "nginx", "1.25.3"}}
	if !slices.Equal(s.Facts, want) {
		t.Fatalf("facts %+v, want %+v", s.Facts, want)
	}
	s, _ = cleanASMService(ASMService{Port: 1, Name: "x; rm", Facts: []ASMFact{{"cert", "not_after", "2027-01-02T03:04:05+02:00"}}})
	if s.Name != "" || s.Facts[0].Value != "2027-01-02T01:04:05Z" {
		t.Fatalf("service %+v", s)
	}
	many := ASMService{Port: 1}
	for i := range 500 {
		many.Facts = append(many.Facts, ASMFact{"software", strings.Repeat("a", i+1), ""})
	}
	if s, _ = cleanASMService(many); len(s.Facts) > maxASMFacts {
		t.Fatalf("%d facts kept", len(s.Facts))
	}
}

func TestASMTargetPort(t *testing.T) {
	for in, want := range map[string]int{"10.0.0.1:443": 443, "[2001:db8::1]:8443": 8443, "app.example.com:80": 80, "app.example.com": 0, "x:99999": 0, "x:-1": 0} {
		if got := asmTargetPort(in); got != want {
			t.Errorf("asmTargetPort(%q) = %d, want %d", in, got, want)
		}
	}
}
