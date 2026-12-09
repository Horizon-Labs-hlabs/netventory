package dnscheck

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"syscall"
)

// nameRe matches a DNS name (lower case, optional leading wildcard label).
var nameRe = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// NormName lower-cases a DNS name and drops the trailing dot.
func NormName(s string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".") }

// ValidName reports whether s (normalised) is a DNS name.
func ValidName(s string) bool { return len(s) <= 253 && nameRe.MatchString(s) }

// NormRecord validates a record as delivered by a source and returns the
// normalised name and value. Sources (and agents) are not trusted to send
// well-formed data: the value decides where the server probes.
func NormRecord(name, typ, value string) (string, string, bool) {
	name = NormName(name)
	if !ValidName(name) {
		return "", "", false
	}
	switch typ {
	case "A", "AAAA":
		a, err := netip.ParseAddr(strings.TrimSpace(value))
		if err != nil || a.Zone() != "" || (typ == "A") != a.Unmap().Is4() {
			return "", "", false
		}
		return name, a.Unmap().String(), true
	case "CNAME":
		v := NormName(value)
		if !ValidName(v) || strings.HasPrefix(v, "*.") {
			return "", "", false
		}
		return name, v, true
	}
	return "", "", false
}

// awsMetadataV6 is the IPv6 address of the AWS instance metadata service;
// the IPv4 one (169.254.169.254) is link-local and covered below.
var awsMetadataV6 = netip.MustParseAddr("fd00:ec2::254")

// Probeable reports whether the server may connect to a for a service check.
// Private networks are the point of the check and stay allowed; the server
// itself (loopback), link-local addresses (cloud metadata services) and
// addresses that are no unicast destination are refused, so a DNS record
// from a source cannot make the server talk to itself or its platform.
func Probeable(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() &&
		!a.IsMulticast() && !a.IsUnspecified() && !a.IsInterfaceLocalMulticast() && a != awsMetadataV6
}

// allowed is Probeable; tests against local servers replace it.
var allowed = Probeable

var errNotProbeable = errors.New("address not probed (loopback, link-local or metadata)")

// dialer refuses non-probeable addresses after name resolution, so a name
// that resolves to 127.0.0.1 is caught as well.
func dialer() *net.Dialer {
	return &net.Dialer{Timeout: dialTimeout, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !allowed(ap.Addr()) {
			return errNotProbeable
		}
		return nil
	}}
}
