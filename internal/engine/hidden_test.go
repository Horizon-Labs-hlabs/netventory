package engine

import (
	"net/netip"
	"testing"
)

func TestIsHidden(t *testing.T) {
	hidden := []netip.Prefix{netip.MustParsePrefix("172.17.0.0/16"), netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("fd00:dead::/64")}
	for addr, want := range map[string]bool{
		"172.17.0.1": true, "172.17.255.9/16": true, "172.18.0.1": false,
		"10.0.0.5": true, "10.0.0.6": false, "::ffff:172.17.0.3": true,
		"fd00:dead::1": true, "fd00:beef::1": false, "garbage": false,
	} {
		if got := isHidden(hidden, addr); got != want {
			t.Errorf("isHidden(%q) = %v, want %v", addr, got, want)
		}
	}
}
