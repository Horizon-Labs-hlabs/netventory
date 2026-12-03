package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"netventory/internal/engine"
)

type ids struct {
	sites  map[string]string
	assets map[string]string
}

func seedManual(ctx context.Context, pool *pgxpool.Pool, ds *dataset) (*ids, error) {
	out := &ids{sites: map[string]string{}, assets: map[string]string{}}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	site := func(key, parent, name, kind, desc string) error {
		var p *string
		if parent != "" {
			v := out.sites[parent]
			p = &v
		}
		var id string
		err := tx.QueryRow(ctx, `INSERT INTO sites(parent_id, name, kind, description) VALUES ($1,$2,$3,$4) RETURNING id::text`, p, name, kind, desc).Scan(&id)
		out.sites[key] = id
		return err
	}
	for _, s := range [][5]string{
		{"eu", "", "Europe", "region", ""},
		{"ham", "eu", "Hamburg HQ", "site", "Headquarters, Speicherstadt"},
		{"ham-b", "ham", "Building A", "building", ""},
		{"ham-r", "ham-b", "Server Room 1", "room", "Ground floor, access via badge"},
		{"ham-a01", "ham-r", "Rack A01", "rack", "42U"},
		{"ham-a02", "ham-r", "Rack A02", "rack", "42U"},
		{"fra", "eu", "Frankfurt DC", "site", "Colocation, primary production site"},
		{"fra-r", "fra", "Cage 4.12", "room", ""},
		{"fra-f01", "fra-r", "Rack F01", "rack", "47U"},
		{"fra-f02", "fra-r", "Rack F02", "rack", "47U"},
		{"ber", "eu", "Berlin Office", "site", "Sales office"},
	} {
		if err := site(s[0], s[1], s[2], s[3], s[4]); err != nil {
			return nil, err
		}
	}
	var labVRF string
	if err := tx.QueryRow(ctx, `INSERT INTO vrfs(name, rd, description) VALUES ('LAB','65000:99','Isolated lab, overlapping address space allowed') RETURNING id::text`).Scan(&labVRF); err != nil {
		return nil, err
	}
	vlanIDs := map[string]string{}
	for _, v := range ds.vlans {
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO vlans(vid, name, site_id) VALUES ($1,$2,$3) RETURNING id::text`, v.vid, v.name, out.sites[v.site]).Scan(&id); err != nil {
			return nil, err
		}
		vlanIDs[fmt.Sprint(v.site, v.vid)] = id
	}
	for _, p := range ds.prefixes {
		var vrf, vl, st, gw *string
		if p.vrf != "" {
			vrf = &labVRF
		}
		if id, ok := vlanIDs[fmt.Sprint(p.site, p.vid)]; ok && p.vid > 0 {
			vl = &id
		}
		if id, ok := out.sites[p.site]; ok {
			st = &id
		}
		if p.gw != "" {
			gw = &p.gw
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO prefixes(cidr, vrf_id, vlan_id, site_id, purpose, gateway, is_pool, description) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
			p.cidr, vrf, vl, st, p.purpose, gw, p.pool, p.desc).Scan(&id); err != nil {
			return nil, fmt.Errorf("prefix %s: %w", p.cidr, err)
		}
		if p.dhcp[0] != "" {
			if _, err := tx.Exec(ctx, `INSERT INTO ip_ranges(prefix_id, start_ip, end_ip, kind, description) VALUES ($1,$2,$3,'dhcp','DHCP pool (kea01)')`, id, p.dhcp[0], p.dhcp[1]); err != nil {
				return nil, err
			}
		}
	}
	for _, a := range ds.manual {
		status := a.status
		if status == "" {
			status = "active"
		}
		var id string
		if err := tx.QueryRow(ctx, `INSERT INTO assets(name, type, status, hostname, vendor, model, serial, os, os_version, site_id, owner, criticality, tags, notes,
				purchase_date, warranty_end, eol_date, environment, url)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14, nullif($15,'')::date, nullif($16,'')::date, nullif($17,'')::date, $18, $19) RETURNING id::text`,
			a.name, a.typ, status, hostnameOf(a), a.vendor, a.model, a.serial, a.os, a.osv, out.sites[a.site], a.owner, a.crit, nz(a.tags), a.notes,
			a.purchase, a.warranty, a.eol, a.env, a.url).Scan(&id); err != nil {
			return nil, fmt.Errorf("asset %s: %w", a.name, err)
		}
		out.assets[a.name] = id
		for _, ip := range a.ips {
			ipStatus := "active"
			if status == "planned" {
				ipStatus = "reserved"
			}
			if _, err := tx.Exec(ctx, `INSERT INTO ip_addresses(address, asset_id, status, dns_name) VALUES ($1,$2,$3,$4)`, ip, id, ipStatus, dnsOf(a, ip)); err != nil {
				return nil, err
			}
		}
		if err := engine.ApplyPrimary(ctx, tx, id); err != nil {
			return nil, err
		}
	}
	for _, r := range ds.reservations {
		if _, err := tx.Exec(ctx, `INSERT INTO ip_addresses(address, status, description) VALUES ($1,'reserved',$2)`, r[0], r[1]); err != nil {
			return nil, err
		}
	}
	for _, r := range ds.manualDNS {
		if _, err := tx.Exec(ctx, `INSERT INTO dns_records(name, type, value, created_by, description) VALUES ($1,$2,$3,'admin','Public DNS (registrar)')`, r.Name, r.Type, r.Value); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit(ctx)
}

func hostnameOf(a *manualAsset) string {
	if a.typ == "application" {
		return ""
	}
	return a.name
}

func dnsOf(a *manualAsset, ip string) string {
	if a.typ == "application" || a.status == "planned" || strings.HasPrefix(ip, "81.") {
		return ""
	}
	switch {
	case strings.HasPrefix(a.site, "fra"):
		return a.name + ".fra.example.net"
	case a.site == "ber":
		return a.name + ".ber.example.net"
	}
	return a.name + ".ham.example.net"
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// finish assigns sites, owners and lifecycle data to discovered assets, adds
// cross-source relations and writes plausible DNS check results.
func finish(ctx context.Context, pool *pgxpool.Pool, ds *dataset, ids *ids) error {
	byName := `(lower(hostname) = lower($1) OR lower(name) = lower($1))`
	for _, h := range ds.hosts {
		if _, err := pool.Exec(ctx, `UPDATE assets SET site_id=$2, owner=$3, criticality=$4, tags=$5 WHERE type <> 'application' AND `+byName,
			h.name, ids.sites[h.site], h.owner, h.crit, nz(h.tags)); err != nil {
			return err
		}
	}
	for i, name := range []string{"pve01", "pve02", "pve03"} {
		if _, err := pool.Exec(ctx, `UPDATE assets SET purchase_date=$2::date, warranty_end=$3::date WHERE `+byName, name, days(-1500), days(55+i*3)); err != nil {
			return err
		}
	}
	for _, name := range []string{"esx01", "esx02", "esx03", "esx04"} {
		if _, err := pool.Exec(ctx, `UPDATE assets SET purchase_date=$2::date, warranty_end=$3::date WHERE `+byName, name, days(-400), days(1425)); err != nil {
			return err
		}
	}
	if err := exec(ctx, pool,
		`UPDATE assets SET eol_date='2023-10-10', notes='Legacy ERP interface server. Migration to erp01 planned; must stay until the old EDI partners are switched.' WHERE name='ham-legacy01'`,
		`UPDATE assets SET status='maintenance', notes='Disk firmware update and PostgreSQL 17 upgrade in progress.' WHERE name='shop-db02'`,
		`UPDATE assets SET status='decommissioned', site_id=(SELECT id FROM sites WHERE name='Hamburg HQ'), notes='Replaced by nas01. Still answers on the network – switch it off.' WHERE name='old-nas01'`,
	); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE assets SET owner = CASE WHEN url LIKE '%shop%' OR url LIKE '%api%' OR url LIKE '%checkout%' THEN 'E-Commerce' ELSE 'Platform Team' END,
			criticality = CASE WHEN environment = 'prod-fra' THEN 'critical' ELSE 'low' END,
			site_id = CASE WHEN environment = 'prod-fra' THEN $1::uuid ELSE $2::uuid END
			WHERE type = 'application' AND environment <> 'production'`,
		`UPDATE assets SET owner='Platform Team', criticality = CASE WHEN name='prod-fra' THEN 'critical' ELSE 'medium' END,
			site_id = CASE WHEN name='prod-fra' THEN $1::uuid ELSE $2::uuid END WHERE type='cluster' AND name IN ('prod-fra','staging-ham')`,
		`UPDATE assets SET owner='Platform Team', criticality='critical', site_id=$1::uuid WHERE type='cluster' AND name='FRA-Prod' AND $2::uuid IS NOT NULL`,
	} {
		if _, err := pool.Exec(ctx, q, ids.sites["fra"], ids.sites["ham"]); err != nil {
			return err
		}
	}

	for _, r := range ds.relations {
		var src, dst string
		find := `SELECT id::text FROM assets WHERE ` + byName + ` ORDER BY (type='application') DESC, (environment='prod-fra') DESC LIMIT 1`
		if err := pool.QueryRow(ctx, find, r[0]).Scan(&src); err != nil {
			return fmt.Errorf("relation source %s: %w", r[0], err)
		}
		if err := pool.QueryRow(ctx, find, r[1]).Scan(&dst); err != nil {
			return fmt.Errorf("relation target %s: %w", r[1], err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO relations(source_asset_id, target_asset_id, type) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, src, dst, r[2]); err != nil {
			return err
		}
	}

	// A laptop that has not reported for a while.
	if err := exec(ctx, pool,
		`UPDATE assets SET last_seen_at = now() - interval '19 days' WHERE name='nb-ber-105'`,
		`UPDATE source_records SET last_seen_at = now() - interval '19 days' WHERE data->>'name'='nb-ber-105'`,
	); err != nil {
		return err
	}

	// DNS check results.
	return exec(ctx, pool,
		`UPDATE dns_records d SET check_at = now() - make_interval(secs => 20 + abs(hashtext(name)) % 240), resolve_state='ok', resolve_error='',
			resolved = CASE WHEN type='CNAME' THEN coalesce((SELECT array_agg(t.value) FROM dns_records t WHERE t.name=d.value AND t.type IN ('A','AAAA')), '{}') ELSE ARRAY[value] END,
			service_state='up', service_port=22, service_detail='tcp/22 open', cert_expires=NULL`,
		`UPDATE dns_records SET service_port=443, service_detail='HTTPS 200', cert_expires = now() + make_interval(days => 25 + abs(hashtext(name)) % 60)
			WHERE name ~ '^(shop|api|checkout|sso|registry|argocd|www|git|wiki|cloud|grafana|vault|netventory|status|metrics|mail|vpn|sftp|erp|lb0|web0|gitlab|nextcloud|fw-|core-sw|dc-sw|nas|netapp)'`,
		`UPDATE dns_records SET check_port=0, service_state='skipped', service_port=NULL, service_detail='' WHERE name ~ '^(dc0|fs0|sql0|rdsh|print0|jump0|ham-legacy|ups-|hvac)'`,
		`UPDATE dns_records SET resolve_state='mismatch', resolved='{10.10.20.30}' WHERE name='erp.ham.example.net'`,
		`UPDATE dns_records SET resolve_state='nxdomain', resolved='{}', resolve_error='NXDOMAIN', service_state=NULL, service_port=NULL, service_detail='' WHERE name='intranet.ham.example.net'`,
		`UPDATE dns_records SET service_state='down', service_port=NULL, service_detail='no answer on tcp/443,80,22' WHERE name IN ('jenkins.ham.example.net','old-nas01.ham.example.net','kafka03.fra.example.net')`,
		`UPDATE dns_records SET service_state='warn', service_detail='HTTPS 200 · certificate expires soon', cert_expires = now() + interval '9 days' WHERE name='registry.example.com'`,
		`UPDATE dns_records SET service_state='warn', service_detail='HTTPS 502' WHERE name='status.ham.example.net'`,
	)
}
