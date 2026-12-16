package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"netventory/internal/dnscheck"
)

type execQueryer interface {
	queryer
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// KindASM is the source kind of attack surface management: a
// netventory-vulnscan agent scans the targets an admin marked.
const KindASM = "agent_asm"

const (
	// MaxASMTargets caps the addresses and names handed to one scanner.
	MaxASMTargets = 10_000
	// asmNetBits is the largest IPv4 subnet that is scanned address by
	// address; of larger ones (and of IPv6 subnets) only the addresses known
	// to the inventory are scanned.
	asmNetBits = 22
)

// ASMMark is one entry of the attack surface list. A prefix mark follows the
// current CIDR of the subnet.
type ASMMark struct {
	ID       string
	Kind     string // ip, dns, wildcard, prefix
	Value    string
	PrefixID *string
	CIDR     string // prefix only
	VRFID    *string
	Excluded bool
}

// ASMTarget is one thing to scan. Net targets are scanned address by address
// and reported under the key of the address.
type ASMTarget struct {
	Key     string `json:"key"`  // ip:<address>, dns:<name> or net:<cidr>
	Kind    string `json:"kind"` // ip, dns, net
	Address string `json:"address,omitempty"`
	Name    string `json:"name,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
}

// ASMScope is the resolved attack surface list.
type ASMScope struct {
	Targets []ASMTarget
	// Exclude lists addresses that are never scanned, also when a name points
	// to them.
	Exclude []netip.Prefix
	// Marks maps the id of every mark to the keys it stands for.
	Marks map[string][]string
	// Truncated is set when the list exceeds MaxASMTargets.
	Truncated bool

	keys map[string]bool
	nets []netip.Prefix
}

// ASMKnownName is a name of the inventory that may match a wildcard.
type ASMKnownName struct {
	Name   string `json:"name"`
	Origin string `json:"origin"` // dns, ingress, url, asset, ip
}

// NormASMName normalises a name to scan; "" if it cannot be one.
func NormASMName(s string) string {
	s = dnscheck.NormName(s)
	if !strings.Contains(s, ".") || strings.Contains(s, "*") || !dnscheck.ValidName(s) {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	return s
}

// MatchWildcard reports whether name lies below the wildcard's domain:
// *.example.com matches a.example.com and a.b.example.com, not example.com.
func MatchWildcard(wildcard, name string) bool {
	suffix, ok := strings.CutPrefix(wildcard, "*")
	return ok && len(suffix) > 1 && len(name) > len(suffix) && strings.HasSuffix(name, suffix)
}

// ASMKnownNames lists the names the inventory knows: DNS records, ingress
// hosts and URLs of applications, FQDNs of assets and names of addresses.
func ASMKnownNames(ctx context.Context, q queryer) ([]ASMKnownName, error) {
	rows, err := q.Query(ctx, `SELECT n, origin FROM (
		SELECT name AS n, 'dns' AS origin, 1 AS prio FROM dns_records
		UNION ALL SELECT unnest(string_to_array(sr.data->'attributes'->>'hosts', ', ')), 'ingress', 2
			FROM source_records sr JOIN assets a ON a.id=sr.asset_id WHERE NOT sr.gone AND a.type='application'
		UNION ALL SELECT substring(url from '^[a-zA-Z]+://([^/:?#]+)'), 'url', 3 FROM assets WHERE url<>'' AND status<>'decommissioned'
		UNION ALL SELECT fqdn, 'asset', 4 FROM assets WHERE fqdn<>'' AND status<>'decommissioned'
		UNION ALL SELECT dns_name, 'ip', 5 FROM ip_addresses WHERE dns_name<>'') x
		WHERE n IS NOT NULL ORDER BY prio, n`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	out := []ASMKnownName{}
	for rows.Next() {
		var k ASMKnownName
		if err := rows.Scan(&k.Name, &k.Origin); err != nil {
			return nil, err
		}
		if k.Name = NormASMName(k.Name); k.Name != "" && !seen[k.Name] {
			seen[k.Name] = true
			out = append(out, k)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, rows.Err()
}

// ASMMarks loads the attack surface list.
func ASMMarks(ctx context.Context, q queryer) ([]ASMMark, error) {
	rows, err := q.Query(ctx, `SELECT t.id::text, t.kind, t.value, t.prefix_id::text, coalesce(p.cidr::text,''), p.vrf_id::text, t.excluded
		FROM asm_targets t LEFT JOIN prefixes p ON p.id=t.prefix_id ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ASMMark{}
	for rows.Next() {
		var m ASMMark
		if err := rows.Scan(&m.ID, &m.Kind, &m.Value, &m.PrefixID, &m.CIDR, &m.VRFID, &m.Excluded); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ResolveASM turns the attack surface list into the targets to scan.
func ResolveASM(ctx context.Context, q queryer) (*ASMScope, error) {
	marks, err := ASMMarks(ctx, q)
	if err != nil {
		return nil, err
	}
	return resolveASM(ctx, q, marks)
}

func resolveASM(ctx context.Context, q queryer, marks []ASMMark) (*ASMScope, error) {
	sc := &ASMScope{Targets: []ASMTarget{}, Exclude: []netip.Prefix{}, Marks: map[string][]string{}, keys: map[string]bool{}}
	noNames := map[string]bool{}
	var noWild []string
	needNames := false
	for _, m := range marks {
		needNames = needNames || m.Kind == "wildcard" && !m.Excluded
		if !m.Excluded {
			continue
		}
		switch m.Kind {
		case "ip":
			if a, err := netip.ParseAddr(m.Value); err == nil {
				sc.Exclude = append(sc.Exclude, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
			}
		case "prefix":
			if p, err := netip.ParsePrefix(m.CIDR); err == nil {
				sc.Exclude = append(sc.Exclude, p.Masked())
			}
		case "dns":
			noNames[m.Value] = true
		case "wildcard":
			noWild = append(noWild, m.Value)
		}
	}
	var names []ASMKnownName
	if needNames {
		var err error
		if names, err = ASMKnownNames(ctx, q); err != nil {
			return nil, err
		}
	}
	add := func(m ASMMark, t ASMTarget) {
		if !sc.keys[t.Key] {
			if len(sc.Targets) >= MaxASMTargets {
				sc.Truncated = true
				return
			}
			sc.keys[t.Key] = true
			sc.Targets = append(sc.Targets, t)
		}
		sc.Marks[m.ID] = append(sc.Marks[m.ID], t.Key)
	}
	addIP := func(m ASMMark, s string) {
		a, err := netip.ParseAddr(s)
		if err != nil || sc.excluded(a.Unmap()) {
			return
		}
		a = a.Unmap()
		add(m, ASMTarget{Key: "ip:" + a.String(), Kind: "ip", Address: a.String()})
	}
	addName := func(m ASMMark, n string) {
		if noNames[n] || slices.ContainsFunc(noWild, func(w string) bool { return MatchWildcard(w, n) }) {
			return
		}
		add(m, ASMTarget{Key: "dns:" + n, Kind: "dns", Name: n})
	}
	for _, m := range marks {
		if m.Excluded {
			continue
		}
		sc.Marks[m.ID] = []string{}
		switch m.Kind {
		case "ip":
			addIP(m, m.Value)
		case "dns":
			addName(m, m.Value)
		case "wildcard":
			for _, n := range names {
				if MatchWildcard(m.Value, n.Name) {
					addName(m, n.Name)
				}
			}
		case "prefix":
			p, err := netip.ParsePrefix(m.CIDR)
			if err != nil {
				continue
			}
			if p = p.Masked(); ASMEveryAddress(p) {
				if !slices.ContainsFunc(sc.Exclude, func(x netip.Prefix) bool { return x.Bits() <= p.Bits() && x.Contains(p.Addr()) }) {
					add(m, ASMTarget{Key: "net:" + p.String(), Kind: "net", CIDR: p.String()})
					sc.nets = append(sc.nets, p)
				}
				continue
			}
			rows, err := q.Query(ctx, `SELECT DISTINCT host(address) FROM ip_addresses WHERE address <<= $1::cidr
				AND vrf_id IS NOT DISTINCT FROM $2::uuid ORDER BY 1 LIMIT $3`, p.String(), m.VRFID, MaxASMTargets)
			if err != nil {
				return nil, err
			}
			var known []string
			for rows.Next() {
				var a string
				if err := rows.Scan(&a); err != nil {
					rows.Close()
					return nil, err
				}
				known = append(known, a)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return nil, err
			}
			for _, a := range known {
				addIP(m, a)
			}
		}
	}
	return sc, nil
}

func (sc *ASMScope) excluded(a netip.Addr) bool {
	return slices.ContainsFunc(sc.Exclude, func(p netip.Prefix) bool { return p.Contains(a) })
}

// ASMEveryAddress reports whether a marked subnet is small enough to be
// scanned address by address.
func ASMEveryAddress(p netip.Prefix) bool { return p.Addr().Is4() && p.Bits() >= asmNetBits }

// Contains reports whether a host key (ip: or dns:) belongs to the attack
// surface, directly or as an address of a marked subnet.
func (sc *ASMScope) Contains(key string) bool {
	if sc.keys[key] && !strings.HasPrefix(key, "net:") {
		return true
	}
	return sc.inNet(key)
}

// inNet reports whether the key is an address of a subnet that is scanned
// address by address.
func (sc *ASMScope) inNet(key string) bool {
	s, ok := strings.CutPrefix(key, "ip:")
	if !ok {
		return false
	}
	a, err := netip.ParseAddr(s)
	return err == nil && !sc.excluded(a) && slices.ContainsFunc(sc.nets, func(p netip.Prefix) bool { return p.Contains(a) })
}

// ASMKnown is what the server already knows about a host. It tells the
// scanner which ports to check besides its list and what still needs a
// vulnerability scan, so the scanner keeps no state of its own.
type ASMKnown struct {
	Ports   []int      `json:"ports,omitempty"`    // open at the last scan
	Extra   []int      `json:"extra,omitempty"`    // reported open by a network scan
	VulnsAt *time.Time `json:"vulns_at,omitempty"` // last complete vulnerability scan
}

// ASMKnownHosts returns the known state of every host of a source.
func ASMKnownHosts(ctx context.Context, q queryer, connectorID string, sc *ASMScope) (map[string]ASMKnown, error) {
	out := map[string]ASMKnown{}
	rows, err := q.Query(ctx, `SELECT sr.external_id, h.vuln_scanned_at,
			coalesce((SELECT array_agg(s.port ORDER BY s.port) FROM asm_services s WHERE s.source_record_id=h.source_record_id AND s.closed_at IS NULL), '{}')::int[]
		FROM asm_hosts h JOIN source_records sr ON sr.id=h.source_record_id WHERE sr.connector_id=$1`, connectorID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var key string
		var k ASMKnown
		if err := rows.Scan(&key, &k.VulnsAt, &k.Ports); err != nil {
			rows.Close()
			return nil, err
		}
		if sc.Contains(key) {
			out[key] = k
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = q.Query(ctx, `SELECT host(i.address), string_agg(s.data->'attributes'->>'open_ports', ',')
		FROM source_records s JOIN connectors c ON c.id=s.connector_id AND c.kind='agent_netscan'
		JOIN ip_addresses i ON i.asset_id=s.asset_id
		WHERE NOT s.gone AND s.data->'attributes'->>'open_ports' <> '' GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var addr, ports string
		if err := rows.Scan(&addr, &ports); err != nil {
			return nil, err
		}
		if key := "ip:" + addr; sc.Contains(key) {
			k := out[key]
			k.Extra = parsePorts(ports)
			out[key] = k
		}
	}
	return out, rows.Err()
}

// pruneASM removes the hosts and subnets of ASM sources that no longer belong
// to the attack surface, together with their findings.
func pruneASM(ctx context.Context, q execQueryer, sc *ASMScope) (int, error) {
	rows, err := q.Query(ctx, `SELECT sr.id::text, sr.external_id FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE c.kind='agent_asm'`)
	if err != nil {
		return 0, err
	}
	drop := []string{}
	for rows.Next() {
		var id, key string
		if err := rows.Scan(&id, &key); err != nil {
			rows.Close()
			return 0, err
		}
		if !sc.Contains(key) {
			drop = append(drop, id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	nets := []string{}
	for _, p := range sc.nets {
		nets = append(nets, p.String())
	}
	if _, err := q.Exec(ctx, `DELETE FROM asm_nets WHERE NOT (cidr::text = ANY($1))`, nets); err != nil {
		return 0, err
	}
	if len(drop) == 0 {
		return 0, nil
	}
	_, err = q.Exec(ctx, `DELETE FROM source_records WHERE id::text = ANY($1)`, drop)
	return len(drop), err
}

// PruneASM removes results of targets that are no longer marked.
func (e *Engine) PruneASM(ctx context.Context) error {
	sc, err := ResolveASM(ctx, e.db)
	if err != nil {
		return err
	}
	_, err = pruneASM(ctx, e.db, sc)
	return err
}

// EnqueueASM queues a scan of these targets (nil: everything) on every
// enabled ASM source whose agent can run it and returns the number of
// sources asked.
func (e *Engine) EnqueueASM(ctx context.Context, keys []string) (int, error) {
	if keys != nil && len(keys) == 0 {
		return 0, nil
	}
	rows, err := e.db.Query(ctx, `SELECT c.id::text FROM connectors c JOIN agents a ON a.id=c.agent_id
		WHERE c.kind='agent_asm' AND c.enabled AND a.enabled AND 'asm' = ANY(a.capabilities) ORDER BY c.id`)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, _, err := e.enqueue(ctx, id, keys, true); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

// asmExternal reports whether the source looks at the targets from outside
// (option view=external).
func asmExternal(opts map[string]string) bool { return opts["view"] == "external" }

func asmRecordData(value string) []byte {
	b, _ := json.Marshal(map[string]string{"name": value})
	return b
}
