package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/engine"
)

// seedAgents adds netventory-agents and a vulnerability scanner with one source
// each and pushes results through the same ingest path real agents use.
func seedAgents(ctx context.Context, pool *pgxpool.Pool, eng *engine.Engine) error {
	agent := func(name, host, arch, ip, seen string) (string, error) {
		tok := make([]byte, 32)
		_, _ = rand.Read(tok)
		sum := sha256.Sum256(tok)
		ips, _ := json.Marshal([]string{ip})
		var id string
		err := pool.QueryRow(ctx, `INSERT INTO agents(name, token_hash, prefix, hostname, version, arch, os, ips, remote_ip, registered_at, last_seen_at)
			VALUES ($1,$2,$3,$4,'0.1.0',$5,'linux',$6,$7, now() - interval '2 days', now() - $8::interval) RETURNING id::text`,
			name, sum[:], fmt.Sprintf("nva_%x", tok[:3]), host, arch, ips, ip, seen).Scan(&id)
		return id, err
	}
	ber, err := agent("berlin-office", "ber-pi01", "arm64", "10.30.10.50", "12 seconds")
	if err != nil {
		return err
	}
	ham, err := agent("hamburg-network", "ham-agent01", "amd64", "10.10.10.50", "25 seconds")
	if err != nil {
		return err
	}
	if _, err := agent("plant-ot", "ot-gw01", "arm64", "172.20.1.10", "3 hours"); err != nil {
		return err
	}
	var berClients, berMgmt string
	if err := pool.QueryRow(ctx, `SELECT (SELECT id::text FROM prefixes WHERE cidr='10.30.30.0/24'), (SELECT id::text FROM prefixes WHERE cidr='10.30.10.0/24')`).Scan(&berClients, &berMgmt); err != nil {
		return err
	}
	source := func(name, kind, agentID string, opts map[string]string) (string, error) {
		cc, _ := json.Marshal(engine.ConnectorConfig{VerifyTLS: true, Options: opts})
		var id string
		err := pool.QueryRow(ctx, `INSERT INTO connectors(name, kind, base_url, config, inventory_interval, status_interval, agent_id)
			VALUES ($1,$2,$3,$4,3600,300,$5) RETURNING id::text`, name, kind, "agent:"+agentID, cc, agentID).Scan(&id)
		return id, err
	}
	scan, err := source("Berlin network scan", "agent_netscan", ber, map[string]string{"prefix_ids": berClients + "," + berMgmt, "ports": "common", "rate": "200"})
	if err != nil {
		return err
	}
	snmp, err := source("Hamburg SNMP", "agent_snmp", ham, map[string]string{"hosts": "10.10.10.2,10.10.10.3,10.10.70.10", "version": "3", "profile": "auto"})
	if err != nil {
		return err
	}

	// Network scan of the Berlin office: known devices merge by MAC/host name + IP, the rest are new finds.
	type found struct{ name, ip, mac, vendor, typ, os, ports string }
	hosts := []found{
		{"fw-ber01", "10.30.10.1", "70:4c:a5:1e:22:01", "Fortinet, Inc.", "firewall", "", "22,443"},
		{"sw-ber01", "10.30.10.2", "f8:7b:20:4d:10:02", "Cisco Systems, Inc", "switch", "", "22,80,443"},
		{"ap-ber-01", "10.30.10.31", "9c:05:d6:b2:e0:11", "Ubiquiti Inc", "access_point", "", "22"},
		{"ap-ber-02", "10.30.10.32", "9c:05:d6:b2:e0:12", "Ubiquiti Inc", "access_point", "", "22"},
		{"prn-ber-01", "10.30.30.20", "00:80:77:5a:31:c2", "Brother industries, LTD.", "printer", "", "80,443,631,9100"},
		{"", "10.30.30.77", "ec:b5:fa:10:9a:41", "Philips Lighting BV", "iot", "", "80,443"},
		{"", "10.30.30.91", "54:2a:1b:6f:03:9e", "Sonos, Inc.", "iot", "", "1400,1443"},
		{"", "10.30.30.112", "d2:41:8c:07:5e:aa", "", "other", "", ""},
		{"meetingroom-tv", "10.30.30.130", "a8:23:fe:44:91:0c", "LG Electronics", "iot", "webOS", "3000,3001"},
	}
	var recs []connector.Record
	var sts []connector.Status
	for _, h := range hosts {
		r := connector.Record{ExternalID: h.mac, Name: h.ip, IPs: []string{h.ip}, Type: h.typ, Vendor: h.vendor, OS: h.os,
			Interfaces: []connector.Interface{{Name: "lan", MAC: h.mac, IPs: []string{h.ip}}},
			Attributes: map[string]string{"discovery": "arp", "mac": h.mac, "seen_on": "eth0", "ttl": "64", "os_hint": "Linux/Unix"}}
		if h.name != "" {
			r.Name, r.Hostname, r.FQDN = h.name, h.name, h.name+".ber.example.net"
			r.Attributes["rdns"] = r.FQDN
		}
		if h.vendor != "" {
			r.Attributes["mac_vendor"] = h.vendor
		} else {
			r.Attributes["mac_randomized"] = "true"
		}
		if h.ports != "" {
			r.Attributes["open_ports"] = h.ports
		}
		recs = append(recs, r)
		sts = append(sts, connector.Status{ExternalID: h.mac, State: "ok", Summary: "up (arp)", Details: map[string]any{"ip": h.ip, "method": "arp", "ttl": 64}})
	}
	if err := eng.IngestInventory(ctx, scan, recs, nil); err != nil {
		return fmt.Errorf("netscan ingest: %w", err)
	}
	if err := eng.IngestStatus(ctx, scan, sts, nil); err != nil {
		return err
	}

	// SNMP: core switches and the NAS, merged into the manual assets by serial number.
	snmpRec := func(name, ip, typ, vendor, model, serial, os, osv, profile string, attrs map[string]string) connector.Record {
		a := map[string]string{"snmp_profile": profile, "sys_name": name, "uptime": fmt.Sprintf("%dd %dh", 40+rnd(name, 200), rnd(name, 24))}
		for k, v := range attrs {
			a[k] = v
		}
		return connector.Record{ExternalID: "snmp:" + ip, Type: typ, Name: name, Hostname: name, Vendor: vendor, Model: model, Serial: serial,
			OS: os, OSVersion: osv, IPs: []string{ip}, Attributes: a}
	}
	srecs := []connector.Record{
		snmpRec("core-sw01", "10.10.10.2", "switch", "Cisco", "Catalyst 9500-24Y4C", "FCW2531L0AB", "IOS-XE", "17.12.4", "switch",
			map[string]string{"port_count": "28", "vlan_count": "7", "vlans": "10,20,30,40,50,60,70", "lldp_neighbors": "core-sw02 Te1/0/1, access-sw01 Gi1/1/1, access-sw02 Gi1/1/1, pve01 eno1, pve02 eno1"}),
		snmpRec("core-sw02", "10.10.10.3", "switch", "Cisco", "Catalyst 9500-24Y4C", "FCW2531L0AC", "IOS-XE", "17.12.4", "switch",
			map[string]string{"port_count": "28", "vlan_count": "7", "vlans": "10,20,30,40,50,60,70", "lldp_neighbors": "core-sw01 Te1/0/1, access-sw03 Gi1/1/1, access-sw04 Gi1/1/1, pve03 eno1"}),
		snmpRec("nas01", "10.10.70.10", "storage", "Synology", "RS3621xs+", "2140QWR0123", "DSM", "7.2.2-72806", "synology",
			map[string]string{"disk_count": "12", "volumes": "volume1 (backup, 87 TB), volume2 (vm-store, 22 TB)", "upgrade_available": "true"}),
	}
	srecs[1].Relations = []connector.RelationRef{{Type: "connected_to", TargetExternalID: "snmp:10.10.10.2"}}
	if err := eng.IngestInventory(ctx, snmp, srecs, nil); err != nil {
		return fmt.Errorf("snmp ingest: %w", err)
	}
	var ssts []connector.Status
	for _, r := range srecs {
		st := connector.Status{ExternalID: r.ExternalID, State: "ok", Summary: "reachable · uptime " + r.Attributes["uptime"]}
		if strings.HasPrefix(r.Name, "nas") {
			st.State, st.Summary = "warn", "reachable · DSM update available"
		}
		ssts = append(ssts, st)
	}
	if err := eng.IngestStatus(ctx, snmp, ssts, nil); err != nil {
		return err
	}
	scanner, err := agent("internet-scanner", "scan01", "amd64", "198.51.100.20", "9 seconds")
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx, `UPDATE agents SET version='0.2.0', capabilities=ARRAY['asm','vulnscan'], scan_allow=ARRAY['81.200.16.0/28']::cidr[] WHERE id=$1`, scanner); err != nil {
		return err
	}
	return seedASM(ctx, pool, eng, scanner)
}
