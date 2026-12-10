package hetzner

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// DNSRecords reads the A, AAAA and CNAME records of all primary zones of the
// project (Hetzner DNS in the Cloud API).
func (c *Client) DNSRecords(ctx context.Context) ([]connector.DNSRecord, error) {
	if !c.include["dns"] {
		return nil, nil
	}
	zones, err := list[zone](ctx, c, c.base, "/zones", "zones")
	if err = optional(err); err != nil {
		return nil, err
	}
	var out []connector.DNSRecord
	seen := map[connector.DNSRecord]bool{}
	for _, z := range zones {
		sets, err := list[rrset](ctx, c, c.base, fmt.Sprintf("/zones/%d/rrsets", z.ID), "rrsets")
		if err != nil {
			return nil, fmt.Errorf("zone %s: %w", z.Name, err)
		}
		for _, r := range zoneRecords(z.Name, sets) {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func normName(s string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".") }

// fqdn resolves a record name ("@", "www", "a.example.com.") in a zone.
func fqdn(name, zoneName string) string {
	zoneName = normName(zoneName)
	switch n := strings.TrimSpace(name); {
	case n == "@" || n == "":
		return zoneName
	case strings.HasSuffix(n, "."):
		return normName(n)
	default:
		return normName(n) + "." + zoneName
	}
}

func zoneRecords(zoneName string, sets []rrset) []connector.DNSRecord {
	var out []connector.DNSRecord
	for _, s := range sets {
		name := fqdn(s.Name, zoneName)
		for _, r := range s.Records {
			v := strings.TrimSpace(r.Value)
			switch s.Type {
			case "A", "AAAA":
				a, err := netip.ParseAddr(v)
				if err != nil || (s.Type == "A") != a.Unmap().Is4() {
					continue
				}
				out = append(out, connector.DNSRecord{Name: name, Type: s.Type, Value: a.Unmap().String()})
			case "CNAME":
				out = append(out, connector.DNSRecord{Name: name, Type: "CNAME", Value: fqdn(v, zoneName)})
			}
		}
	}
	return out
}
