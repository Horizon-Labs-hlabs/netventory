package httpapi

import "testing"

func TestParseHiddenNetwork(t *testing.T) {
	for in, want := range map[string]string{
		"172.17.0.5": "172.17.0.5/32", " 172.17.3.4/16 ": "172.17.0.0/16", "2001:db8::1": "2001:db8::1/128",
		"2001:db8::1/64": "2001:db8::/64", "::ffff:10.0.0.1": "10.0.0.1/32",
	} {
		got, err := parseHiddenNetwork(in)
		if err != nil || got.String() != want {
			t.Errorf("%q: got %v, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "foo", "10.0.0.0/40"} {
		if _, err := parseHiddenNetwork(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}
