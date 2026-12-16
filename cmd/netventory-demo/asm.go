package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
	"netventory/internal/engine"
)

// seedASM marks the public DMZ and *.example.com as attack surface and stores
// two scans of an external scanner, so there is a history of changes.
func seedASM(ctx context.Context, pool *pgxpool.Pool, eng *engine.Engine, agentID string) error {
	cc, _ := json.Marshal(engine.ConnectorConfig{VerifyTLS: true, Options: map[string]string{"view": "external"}})
	var id string
	if err := pool.QueryRow(ctx, `INSERT INTO connectors(name, kind, base_url, config, inventory_interval, status_interval, agent_id)
		VALUES ('Internet view', 'agent_asm', $1, $2, 86400, 120, $3) RETURNING id::text`, "agent:"+agentID, cc, agentID).Scan(&id); err != nil {
		return err
	}
	if err := exec(ctx, pool,
		`INSERT INTO asm_targets(kind, value, note, created_by) VALUES ('wildcard', '*.example.com', 'Everything we publish', 'admin')`,
		`INSERT INTO asm_targets(kind, value, prefix_id, created_by) SELECT 'prefix', '', id, 'admin' FROM prefixes WHERE cidr='81.200.16.0/28'`); err != nil {
		return err
	}

	// facts: "kind:name=value", separated by |
	svc := func(port int, name, title, facts string) engine.ASMService {
		s := engine.ASMService{Port: port, Name: name, Title: title, TLS: strings.Contains(facts, "tls:")}
		if strings.HasPrefix(name, "http") {
			s.HTTPStatus = 200
		}
		for _, f := range strings.Split(facts, "|") {
			k, rest, _ := strings.Cut(f, ":")
			n, v, _ := strings.Cut(rest, "=")
			s.Facts = append(s.Facts, engine.ASMFact{Kind: k, Name: n, Value: v})
		}
		return s
	}
	tls := func(host, issuer string, daysLeft int) string {
		return fmt.Sprintf("tls:version=TLS 1.3|cert:subject=CN=%s|cert:issuer=%s|cert:names=%s|cert:not_after=%s", host, issuer, host, days(daysLeft)+"T12:00:00Z")
	}
	const le, hsts = "CN=R12,O=Let's Encrypt", "|header:strict-transport-security=max-age=31536000"
	host := func(key, addr string, services ...engine.ASMService) engine.ASMHost {
		h := engine.ASMHost{Key: key, State: "ok", Services: services, VulnComplete: true}
		if strings.HasPrefix(key, "dns:") {
			h.Resolved = []string{addr}
		}
		return h
	}
	scan := func(second bool) engine.ASMResult {
		nginx, keycloak := "1.27.4", "26.4.1"
		if second {
			nginx, keycloak = "1.29.3", "26.4.2"
		}
		web := func(h, title, extra string, left int) engine.ASMService {
			return svc(443, "https", title, "software:Nginx="+nginx+"|header:server=nginx|"+tls(h, le, left)+extra)
		}
		hosts := []engine.ASMHost{
			host("dns:shop.example.com", "81.200.16.5", svc(80, "http", "", "header:server=nginx"), web("shop.example.com", "Example Shop", hsts+"|software:React=|cookie:shop_session=", 61)),
			host("dns:api.example.com", "81.200.16.5", web("api.example.com", "", hsts+"|header:x-api-version=2.14.1", 61)),
			host("dns:sso.example.com", "81.200.16.6", web("sso.example.com", "Sign in to Example", hsts+"|software:Keycloak="+keycloak, 44)),
			host("dns:registry.example.com", "81.200.16.6", web("registry.example.com", "Harbor", "|software:Harbor=2.13.1", 9)),
			host("dns:mail.example.com", "81.200.16.8", svc(25, "smtp", "", "banner:greeting=220 mail.example.com ESMTP Postfix|software:Postfix="), svc(443, "https", "Webmail", "software:Roundcube=1.6.9|header:x-powered-by=PHP/8.2.12|"+tls("mail.example.com", le, 33))),
			host("dns:sftp.example.com", "81.200.16.12", svc(22, "ssh", "", "banner:greeting=SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10|software:OpenSSH=8.9p1")),
			host("ip:81.200.16.5", "", svc(80, "http", "", "header:server=nginx")),
		}
		res := engine.ASMResult{Final: true, Nets: []engine.ASMNet{{CIDR: "81.200.16.0/28", State: "ok", Complete: true}}, Vulns: []connector.Vuln{
			{ExternalID: "dns:mail.example.com", CVE: "CVE-2025-49113", Severity: "critical", CVSS: 9.9, Title: "Roundcube Webmail < 1.6.11 - Remote Code Execution", Target: "mail.example.com:443", TemplateID: "CVE-2025-49113"},
		}}
		if second {
			hosts[1].Services = append(hosts[1].Services, svc(8443, "https", "Swagger UI", "software:Swagger UI=5.17.14|"+tls("api.example.com", le, 61)))
			hosts = append(hosts, host("ip:81.200.16.11", "", svc(3389, "rdp", "", "tls:version=TLS 1.2|cert:subject=CN=WIN-7Q2M|cert:issuer=CN=WIN-7Q2M|cert:not_after="+days(120)+"T12:00:00Z")))
		}
		res.Hosts = hosts
		return res
	}
	for _, second := range []bool{false, true} {
		if _, err := eng.IngestASM(ctx, id, scan(second), nil); err != nil {
			return fmt.Errorf("attack surface scan: %w", err)
		}
	}
	return nil
}
