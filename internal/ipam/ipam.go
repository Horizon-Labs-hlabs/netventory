// Package ipam contains pure IP address management logic: prefix hierarchy,
// utilisation, free ranges and next-free-address allocation. It has no
// database dependency and is exhaustively unit tested.
package ipam

import (
	"math/big"
	"net/netip"
	"sort"
)

// Size returns the number of addresses in p as big.Int (IPv6-safe).
func Size(p netip.Prefix) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits()))
}

// Usable returns the number of assignable host addresses.
// IPv4: network and broadcast are excluded except for /31 and /32 (RFC 3021).
// IPv6: the subnet-router anycast address (all zeros) is excluded except /127, /128.
func Usable(p netip.Prefix) *big.Int {
	n := Size(p)
	host := p.Addr().BitLen() - p.Bits()
	switch {
	case p.Addr().Is4() && host >= 2:
		return n.Sub(n, big.NewInt(2))
	case p.Addr().Is6() && host >= 2:
		return n.Sub(n, big.NewInt(1))
	}
	return n
}

// Broadcast returns the last address of the prefix.
func Last(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	host := p.Addr().BitLen() - p.Bits()
	for i := len(b) - 1; i >= 0 && host > 0; i-- {
		bits := min(host, 8)
		b[i] |= byte(1<<bits - 1)
		host -= bits
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// IsReserved reports whether a is the network or broadcast address of p
// (and thus must not be assigned to a host).
func IsReserved(p netip.Prefix, a netip.Addr) bool {
	host := p.Addr().BitLen() - p.Bits()
	if host < 2 {
		return false
	}
	p = p.Masked()
	if a == p.Addr() {
		return true
	}
	return p.Addr().Is4() && a == Last(p)
}

// Utilization returns used/usable in percent (0..100) for prefixes that
// are small enough to make a percentage meaningful (IPv4 or IPv6 >= /64 with
// tiny counts give ~0%).
func Utilization(p netip.Prefix, used int) float64 {
	u := new(big.Float).SetInt(Usable(p))
	if u.Sign() == 0 {
		return 0
	}
	f, _ := new(big.Float).Quo(big.NewFloat(float64(used)*100), u).Float64()
	if f > 100 {
		f = 100
	}
	return f
}

// Range is an inclusive address range.
type Range struct {
	Start netip.Addr `json:"start"`
	End   netip.Addr `json:"end"`
}

// NextFree returns the first assignable address in p that is not in used
// and not inside any of the excluded ranges (DHCP pools, reservations).
// The scan is bounded to keep requests cheap on huge IPv6 prefixes.
func NextFree(p netip.Prefix, used map[netip.Addr]bool, exclude []Range) (netip.Addr, bool) {
	p = p.Masked()
	a := p.Addr()
	for i := 0; i < 1<<20; i++ {
		if !p.Contains(a) {
			return netip.Addr{}, false
		}
		if !IsReserved(p, a) && !used[a] && !inRanges(a, exclude) {
			return a, true
		}
		a = a.Next()
		if !a.IsValid() {
			break
		}
	}
	return netip.Addr{}, false
}

func inRanges(a netip.Addr, rs []Range) bool {
	for _, r := range rs {
		if a.Compare(r.Start) >= 0 && a.Compare(r.End) <= 0 {
			return true
		}
	}
	return false
}

// FreeRanges lists contiguous unused host ranges in p (max limit entries).
func FreeRanges(p netip.Prefix, used []netip.Addr, limit int) []Range {
	p = p.Masked()
	first, last := p.Addr(), Last(p)
	if IsReserved(p, first) {
		first = first.Next()
	}
	if p.Addr().Is4() && IsReserved(p, last) {
		last = last.Prev()
	}
	sorted := make([]netip.Addr, 0, len(used))
	for _, u := range used {
		if p.Contains(u) {
			sorted = append(sorted, u)
		}
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Less(sorted[j]) })
	var out []Range
	cur := first
	for _, u := range sorted {
		if u.Less(cur) {
			continue
		}
		if cur.Less(u) {
			out = append(out, Range{cur, u.Prev()})
			if len(out) >= limit {
				return out
			}
		}
		cur = u.Next()
		if !cur.IsValid() {
			return out
		}
	}
	if cur.IsValid() && (cur.Less(last) || cur == last) {
		out = append(out, Range{cur, last})
	}
	return out
}

// Node is one prefix in a computed hierarchy.
type Node struct {
	ID       string
	Prefix   netip.Prefix
	ParentID string
	Depth    int
}

// Hierarchy computes parent relationships purely from CIDR containment:
// the parent of a prefix is the most specific other prefix containing it.
// Input prefixes must belong to the same VRF.
func Hierarchy(items map[string]netip.Prefix) []Node {
	nodes := make([]Node, 0, len(items))
	for id, p := range items {
		nodes = append(nodes, Node{ID: id, Prefix: p.Masked()})
	}
	// Sort: address family, then address, then shorter prefix first.
	sort.Slice(nodes, func(i, j int) bool {
		a, b := nodes[i].Prefix, nodes[j].Prefix
		if a.Addr().Is4() != b.Addr().Is4() {
			return a.Addr().Is4()
		}
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c < 0
		}
		return a.Bits() < b.Bits()
	})
	var stack []int
	for i := range nodes {
		for len(stack) > 0 {
			top := nodes[stack[len(stack)-1]].Prefix
			if top.Addr().Is4() == nodes[i].Prefix.Addr().Is4() && top.Bits() < nodes[i].Prefix.Bits() && top.Contains(nodes[i].Prefix.Addr()) {
				break
			}
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 {
			nodes[i].ParentID = nodes[stack[len(stack)-1]].ID
			nodes[i].Depth = len(stack)
		}
		stack = append(stack, i)
	}
	return nodes
}

// LongestMatch returns the id of the most specific prefix containing a.
func LongestMatch(items map[string]netip.Prefix, a netip.Addr) (string, bool) {
	best, bestBits := "", -1
	for id, p := range items {
		if p.Contains(a) && p.Bits() > bestBits {
			best, bestBits = id, p.Bits()
		}
	}
	return best, bestBits >= 0
}
