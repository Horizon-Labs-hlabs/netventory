package httpapi

import (
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"netventory/internal/audit"
)

type dnsRow struct {
	ID            string     `json:"id" db:"id"`
	Name          string     `json:"name" db:"name"`
	Type          string     `json:"type" db:"type"`
	Value         string     `json:"value" db:"value"`
	ConnectorID   *string    `json:"connector_id" db:"connector_id"`
	ConnectorName *string    `json:"connector_name" db:"connector_name"`
	Source        *string    `json:"source" db:"source"`
	Description   string     `json:"description" db:"description"`
	CheckPort     *int       `json:"check_port" db:"check_port"`
	CreatedBy     string     `json:"created_by" db:"created_by"`
	LastSeenAt    time.Time  `json:"last_seen_at" db:"last_seen_at"`
	CheckAt       *time.Time `json:"check_at" db:"check_at"`
	ResolveState  *string    `json:"resolve_state" db:"resolve_state"`
	Resolved      []string   `json:"resolved" db:"resolved"`
	ResolveError  string     `json:"resolve_error" db:"resolve_error"`
	ServiceState  *string    `json:"service_state" db:"service_state"`
	ServicePort   *int       `json:"service_port" db:"service_port"`
	ServiceDetail string     `json:"service_detail" db:"service_detail"`
	CertExpires   *time.Time `json:"cert_expires" db:"cert_expires"`
	AssetID       *string    `json:"asset_id" db:"asset_id"`
	AssetName     *string    `json:"asset_name" db:"asset_name"`
	AssetType     *string    `json:"asset_type" db:"asset_type"`
	Duplicate     bool       `json:"duplicate" db:"duplicate"`
}

// The asset behind a record: the owner of the address (A/AAAA), else an
// asset whose FQDN or host name matches the record name.
const dnsSelect = `SELECT d.id::text, d.name, d.type, d.value, d.connector_id::text, c.name AS connector_name, c.kind AS source,
	d.description, d.check_port, d.created_by, d.last_seen_at, d.check_at, d.resolve_state, d.resolved, d.resolve_error,
	d.service_state, d.service_port, d.service_detail, d.cert_expires,
	x.id::text AS asset_id, x.name AS asset_name, x.type AS asset_type,
	EXISTS(SELECT 1 FROM dns_records o WHERE o.name=d.name AND o.type=d.type AND o.value<>d.value) AS duplicate
	FROM dns_records d LEFT JOIN connectors c ON c.id=d.connector_id
	LEFT JOIN LATERAL (
		SELECT a.id, a.name, a.type FROM assets a WHERE
			(d.type IN ('A','AAAA') AND EXISTS(SELECT 1 FROM ip_addresses i WHERE i.asset_id=a.id AND host(i.address)=d.value))
			OR lower(a.fqdn)=d.name OR (a.hostname<>'' AND lower(a.hostname)=split_part(d.name,'.',1))
		ORDER BY (d.type IN ('A','AAAA') AND EXISTS(SELECT 1 FROM ip_addresses i WHERE i.asset_id=a.id AND host(i.address)=d.value)) DESC, a.name
		LIMIT 1) x ON true`

// GET /api/dns?q=&source=&status=problem|ok|unchecked
func (s *Server) listDNS(w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	where := []string{"true"}
	args := []any{}
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		p := arg("%" + escapeLike(strings.ToLower(v)) + "%")
		where = append(where, "(d.name LIKE "+p+" OR d.value LIKE "+p+" OR lower(d.description) LIKE "+p+")")
	}
	switch v := q.Get("source"); v {
	case "":
	case "manual":
		where = append(where, "d.connector_id IS NULL")
	default:
		where = append(where, "d.connector_id="+arg(v)+"::uuid")
	}
	switch q.Get("status") {
	case "problem":
		where = append(where, "(d.resolve_state IN ('mismatch','nxdomain','error') OR d.service_state IN ('down','warn'))")
	case "ok":
		where = append(where, "d.resolve_state='ok' AND d.service_state IN ('up','skipped')")
	case "unchecked":
		where = append(where, "d.check_at IS NULL")
	}
	rows, err := list[dnsRow](r.Context(), s.db, dnsSelect+` WHERE `+strings.Join(where, " AND ")+` ORDER BY array_reverse(string_to_array(d.name,'.')), d.type, d.value LIMIT 5000`, args...)
	if err != nil {
		return err
	}
	type src struct {
		ID   string `json:"id" db:"id"`
		Name string `json:"name" db:"name"`
	}
	sources, err := list[src](r.Context(), s.db, `SELECT id::text, name FROM connectors WHERE kind='pihole' ORDER BY name`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"items": rows, "sources": sources, "checking": s.engine.DNSChecksRunning()})
	return nil
}

var dnsNameRe = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

type dnsInput struct {
	Name        *string `json:"name"`
	Type        *string `json:"type"`
	Value       *string `json:"value"`
	Description *string `json:"description"`
	CheckPort   *int    `json:"check_port"`
	AutoPort    bool    `json:"auto_port"` // true: reset check_port to automatic
}

func normName(s string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".") }

func validateDNS(name, typ, value string) (string, error) {
	if len(name) > 253 || !dnsNameRe.MatchString(name) {
		return "", errBad("invalid_name", "invalid DNS name")
	}
	switch typ {
	case "A", "AAAA":
		a, err := netip.ParseAddr(value)
		if err != nil || (typ == "A") != a.Unmap().Is4() {
			return "", errBad("invalid_value", "value must be an IPv4 (A) or IPv6 (AAAA) address")
		}
		return a.Unmap().String(), nil
	case "CNAME":
		v := normName(value)
		if len(v) > 253 || !dnsNameRe.MatchString(v) {
			return "", errBad("invalid_value", "CNAME target must be a DNS name")
		}
		return v, nil
	}
	return "", errBad("invalid_type", "type must be A, AAAA or CNAME")
}

// POST /api/dns – manual record
func (s *Server) createDNS(w http.ResponseWriter, r *http.Request) error {
	var in dnsInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Name == nil || in.Type == nil || in.Value == nil {
		return errBad("missing_fields", "name, type and value are required")
	}
	name, typ := normName(*in.Name), strings.ToUpper(strings.TrimSpace(*in.Type))
	value, err := validateDNS(name, typ, *in.Value)
	if err != nil {
		return err
	}
	desc := ""
	if in.Description != nil {
		desc = strings.TrimSpace(*in.Description)
	}
	if len(desc) > 500 {
		return errBad("too_long", "description is too long")
	}
	if in.CheckPort != nil && (*in.CheckPort < 0 || *in.CheckPort > 65535) {
		return errBad("invalid_port", "port must be 0–65535")
	}
	a := actor(r)
	var id string
	err = s.db.QueryRow(r.Context(), `INSERT INTO dns_records(name, type, value, description, check_port, created_by) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT DO NOTHING RETURNING id::text`, name, typ, value, desc, in.CheckPort, a.Username).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict("exists", "this record already exists")
	}
	if err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, a, "dns.created", "dns", id, name, map[string]string{"type": typ, "value": value})
	s.engine.TriggerDNSChecks()
	writeJSON(w, 201, map[string]string{"id": id})
	return nil
}

// PATCH /api/dns/{id} – description and check port for every record; name,
// type and value only for manual ones (Pi-hole owns its records).
func (s *Server) updateDNS(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var in dnsInput
	if err := decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var name, typ, value string
	var cid *string
	if err := s.db.QueryRow(ctx, `SELECT name, type, value, connector_id::text FROM dns_records WHERE id=$1`, id).Scan(&name, &typ, &value, &cid); err != nil {
		return err
	}
	sets, args := []string{}, []any{id}
	set := func(col string, v any) { args = append(args, v); sets = append(sets, col+"=$"+strconv.Itoa(len(args))) }
	if in.Name != nil || in.Type != nil || in.Value != nil {
		if cid != nil {
			return errBad("source_owned", "records from Pi-hole are changed in Pi-hole")
		}
		if in.Name != nil {
			name = normName(*in.Name)
		}
		if in.Type != nil {
			typ = strings.ToUpper(strings.TrimSpace(*in.Type))
		}
		if in.Value != nil {
			value = *in.Value
		}
		v, err := validateDNS(name, typ, value)
		if err != nil {
			return err
		}
		set("name", name)
		set("type", typ)
		set("value", v)
		sets = append(sets, "check_at=NULL", "resolve_state=NULL", "service_state=NULL")
	}
	if in.Description != nil {
		d := strings.TrimSpace(*in.Description)
		if len(d) > 500 {
			return errBad("too_long", "description is too long")
		}
		set("description", d)
	}
	if in.AutoPort {
		sets = append(sets, "check_port=NULL")
	} else if in.CheckPort != nil {
		if *in.CheckPort < 0 || *in.CheckPort > 65535 {
			return errBad("invalid_port", "port must be 0–65535")
		}
		set("check_port", *in.CheckPort)
	}
	if len(sets) == 0 {
		writeJSON(w, 200, map[string]string{"id": id})
		return nil
	}
	if _, err := s.db.Exec(ctx, `UPDATE dns_records SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...); err != nil {
		return err // unique violations become 409 in writeErr
	}
	audit.Log(ctx, s.db, actor(r), "dns.updated", "dns", id, name, in)
	s.engine.TriggerDNSChecks()
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}

// DELETE /api/dns/{id} – manual records only.
func (s *Server) deleteDNS(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var name string
	err := s.db.QueryRow(r.Context(), `DELETE FROM dns_records WHERE id=$1 AND connector_id IS NULL RETURNING name`, id).Scan(&name)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err != nil {
		return errBad("source_owned", "only manual records can be deleted – Pi-hole records are removed in Pi-hole")
	}
	audit.Log(r.Context(), s.db, actor(r), "dns.deleted", "dns", id, name, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// POST /api/dns/check – run all checks now.
func (s *Server) checkDNS(w http.ResponseWriter, _ *http.Request) error {
	writeJSON(w, 202, map[string]bool{"started": s.engine.TriggerDNSChecks()})
	return nil
}
