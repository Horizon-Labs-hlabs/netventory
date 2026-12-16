package httpapi

import "strings"

// asmEventCodes are the changes between two scans that raise an alert. They
// stay open until somebody handles them or they no longer apply.
var asmEventCodes = []struct{ code, sev string }{
	{"asm_host_unknown", "crit"},
	{"asm_host_new", "warn"},
	{"asm_port_new", "warn"},
	{"asm_dns_moved", "warn"},
	{"asm_header_lost", "warn"},
}

func isASMEvent(code string) bool {
	for _, e := range asmEventCodes {
		if e.code == code {
			return true
		}
	}
	return false
}

// asmEventItems lists the open events of one kind ($1); the id is
// "<host>:<event>".
const asmEventItems = `SELECT h.source_record_id::text || ':' || x.id::text AS id, h.value || coalesce(':' || x.port::text, '') AS label,
	concat_ws(' · ', nullif(a.name, ''), nullif(x.subject, ''), nullif(concat_ws(' → ', nullif(x.old_value, ''), nullif(x.new_value, '')), '')) AS sub
	FROM asm_events x JOIN asm_hosts h ON h.source_record_id=x.source_record_id JOIN source_records sr ON sr.id=h.source_record_id LEFT JOIN assets a ON a.id=sr.asset_id
	WHERE x.code=$1 AND x.severity<>'info' AND x.resolved_at IS NULL AND x.done_at IS NULL ORDER BY x.id DESC`

// asmExternalView matches sources that look at the targets from outside.
const asmExternalView = `coalesce(c.config->'options'->>'view', '')='external'`

// The same finding seen by two scanners is one entry.
func asmVulnItems(severities string) string {
	return `SELECT id, label, sub FROM (SELECT DISTINCT ON (v.cve, v.target) v.source_record_id::text AS id, v.cve || ' · ' || v.target AS label, v.title AS sub, v.cvss
		FROM (` + asmOpenVulns + `) v WHERE v.severity IN (` + severities + `) ORDER BY v.cve, v.target, v.source_record_id) d ORDER BY cvss DESC NULLS LAST, label`
}

func asmPortItems(view string) string {
	return `SELECT id, label, sub FROM (SELECT DISTINCT ON (h.value, s.port) h.source_record_id::text AS id, h.value, s.port, h.value || ':' || s.port::text AS label,
		concat_ws(' · ', asm_risky_port(s.port), nullif(a.name, '')) AS sub
		FROM asm_services s JOIN asm_hosts h ON h.source_record_id=s.source_record_id JOIN source_records sr ON sr.id=h.source_record_id
		JOIN connectors c ON c.id=sr.connector_id LEFT JOIN assets a ON a.id=sr.asset_id
		WHERE s.closed_at IS NULL AND asm_risky_port(s.port) IS NOT NULL AND ` + view + ` ORDER BY h.value, s.port, h.source_record_id) d ORDER BY value, port`
}

// asmCertItems lists services whose certificate expiry matches the condition.
func asmCertItems(cond string) string {
	return `SELECT id, label, sub FROM (SELECT DISTINCT ON (host, port) id, host, port, host || ':' || port::text AS label, to_char(expires, 'YYYY-MM-DD') AS sub, expires
		FROM (SELECT h.source_record_id::text AS id, h.value AS host, s.port, CASE WHEN f.kind='cert' AND f.name='not_after' THEN f.value::timestamptz END AS expires
			FROM asm_facts f JOIN asm_services s ON s.id=f.service_id JOIN asm_hosts h ON h.source_record_id=s.source_record_id) e
		WHERE ` + cond + ` ORDER BY host, port, id) d ORDER BY expires, label`
}

// asmChecks are the alerts of attack surface management that follow from the
// current state, plus one check per kind of open event.
var asmChecks = func() []alertCheck {
	checks := []alertCheck{
		{"asm_vuln", "crit", "/asm?tab=vulns", asmVulnItems(`'critical','high'`), nil},
		{"asm_port_risky", "crit", "/asm?tab=ports", asmPortItems(asmExternalView), nil},
		{"asm_cert", "crit", "/asm?tab=certs", asmCertItems(`expires < now()`), nil},
		{"asm_vuln_medium", "warn", "/asm?tab=vulns", asmVulnItems(`'medium'`), nil},
		{"asm_port_admin", "warn", "/asm?tab=ports", asmPortItems(`NOT ` + asmExternalView), nil},
		{"asm_cert_soon", "warn", "/asm?tab=certs", asmCertItems(`expires >= now() AND expires < now() + interval '14 days'`), nil},
		{"asm_tls_old", "warn", "/asm?tab=certs", `SELECT id, label, sub FROM (SELECT DISTINCT ON (h.value, s.port) h.source_record_id::text AS id, h.value || ':' || s.port::text AS label, f.value AS sub
			FROM asm_facts f JOIN asm_services s ON s.id=f.service_id JOIN asm_hosts h ON h.source_record_id=s.source_record_id
			WHERE f.kind='tls' AND f.name='legacy' ORDER BY h.value, s.port, h.source_record_id) d ORDER BY label`, nil},
		// Marked, scanned at least once, but no scanner could reach it.
		{"asm_not_covered", "warn", "/asm?tab=targets", `SELECT t.id::text AS id, coalesce(p.cidr::text, t.value) AS label, x.sub FROM asm_targets t LEFT JOIN prefixes p ON p.id=t.prefix_id
			CROSS JOIN LATERAL (SELECT string_agg(DISTINCT y.state, ', ' ORDER BY y.state) AS sub, bool_or(y.state IN ('ok','unreachable','partial')) AS covered FROM (
				SELECT h.state FROM asm_hosts h WHERE (t.kind IN ('ip','dns') AND h.kind=t.kind AND h.value=t.value)
					OR (t.kind='wildcard' AND h.kind='dns' AND right(h.value, length(t.value)-1)=substr(t.value, 2))
					OR (t.kind='prefix' AND CASE WHEN h.kind='ip' THEN h.value::inet <<= p.cidr ELSE false END)
				UNION ALL SELECT n.state FROM asm_nets n WHERE t.kind='prefix' AND n.cidr=p.cidr) y WHERE y.state<>'excluded') x
			WHERE NOT t.excluded AND x.covered = false ORDER BY 2`, nil},
		{"asm_stale", "warn", "/sources", `SELECT c.id::text AS id, c.name AS label, coalesce(to_char(c.last_inventory_at, 'YYYY-MM-DD'), '') AS sub FROM connectors c
			WHERE c.kind='agent_asm' AND c.enabled AND EXISTS(SELECT 1 FROM asm_targets WHERE NOT excluded)
			AND coalesce(c.last_inventory_at, c.created_at) < now() - make_interval(secs => c.inventory_interval * 2 + 43200) ORDER BY c.name`, nil},
	}
	for _, e := range asmEventCodes {
		link := "/asm?tab=events"
		if strings.HasPrefix(e.code, "asm_host") {
			link = "/asm"
		}
		checks = append(checks, alertCheck{e.code, e.sev, link, asmEventItems, []any{e.code}})
	}
	return checks
}()
