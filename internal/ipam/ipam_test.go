package ipam

import (
	"net/netip"
	"testing"
)

func mp(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ma(s string) netip.Addr   { return netip.MustParseAddr(s) }

func TestUsable(t *testing.T) {
	cases := map[string]int64{"10.0.0.0/24": 254, "10.0.0.0/30": 2, "10.0.0.0/31": 2, "10.0.0.1/32": 1, "2001:db8::/126": 3, "2001:db8::/127": 2, "2001:db8::1/128": 1}
	for p, want := range cases {
		if got := Usable(mp(p)).Int64(); got != want {
			t.Errorf("%s: got %d want %d", p, got, want)
		}
	}
	if Usable(mp("2001:db8::/64")).String() != "18446744073709551615" {
		t.Error("IPv6 /64 usable count wrong")
	}
}

func TestReservedAndLast(t *testing.T) {
	p := mp("192.168.1.0/24")
	if Last(p) != ma("192.168.1.255") {
		t.Fatal("last address wrong")
	}
	if !IsReserved(p, ma("192.168.1.0")) || !IsReserved(p, ma("192.168.1.255")) || IsReserved(p, ma("192.168.1.1")) {
		t.Fatal("reserved detection wrong")
	}
	if IsReserved(mp("10.0.0.0/31"), ma("10.0.0.0")) {
		t.Fatal("/31 has no reserved addresses")
	}
	if Last(mp("2001:db8::/120")) != ma("2001:db8::ff") {
		t.Fatal("IPv6 last wrong")
	}
}

func TestNextFree(t *testing.T) {
	p := mp("10.1.0.0/29") // .1-.6 usable
	used := map[netip.Addr]bool{ma("10.1.0.1"): true, ma("10.1.0.2"): true}
	ex := []Range{{ma("10.1.0.3"), ma("10.1.0.4")}}
	a, ok := NextFree(p, used, ex)
	if !ok || a != ma("10.1.0.5") {
		t.Fatalf("got %v %v", a, ok)
	}
	used[ma("10.1.0.5")], used[ma("10.1.0.6")] = true, true
	if _, ok := NextFree(p, used, ex); ok {
		t.Fatal("full subnet must report no free address")
	}
	a, ok = NextFree(mp("2001:db8::/64"), nil, nil)
	if !ok || a != ma("2001:db8::1") {
		t.Fatalf("ipv6 next free: %v", a)
	}
}

func TestFreeRanges(t *testing.T) {
	got := FreeRanges(mp("10.0.0.0/28"), []netip.Addr{ma("10.0.0.1"), ma("10.0.0.5"), ma("10.0.0.6"), ma("10.0.0.14")}, 10)
	want := []Range{{ma("10.0.0.2"), ma("10.0.0.4")}, {ma("10.0.0.7"), ma("10.0.0.13")}}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("range %d: got %v want %v", i, got[i], want[i])
		}
	}
}

func TestUtilization(t *testing.T) {
	if u := Utilization(mp("10.0.0.0/24"), 127); u < 49.9 || u > 50.1 {
		t.Fatalf("got %f", u)
	}
}

func TestHierarchy(t *testing.T) {
	items := map[string]netip.Prefix{
		"a": mp("10.0.0.0/8"), "b": mp("10.1.0.0/16"), "c": mp("10.1.2.0/24"),
		"d": mp("10.2.0.0/16"), "e": mp("192.168.0.0/24"), "f": mp("2001:db8::/32"), "g": mp("2001:db8:1::/48"),
	}
	parent := map[string]string{}
	for _, n := range Hierarchy(items) {
		parent[n.ID] = n.ParentID
	}
	want := map[string]string{"a": "", "b": "a", "c": "b", "d": "a", "e": "", "f": "", "g": "f"}
	for k, v := range want {
		if parent[k] != v {
			t.Errorf("%s: parent %q want %q", k, parent[k], v)
		}
	}
	id, ok := LongestMatch(items, ma("10.1.2.3"))
	if !ok || id != "c" {
		t.Errorf("longest match got %s", id)
	}
}
