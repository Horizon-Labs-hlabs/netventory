package httpapi

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"netventory/internal/audit"
)

// csvSafe neutralises spreadsheet formula injection (=, +, -, @, tab, CR).
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var assetCSVHeader = []string{"name", "type", "status", "hostname", "fqdn", "ip", "vendor", "model", "serial", "os", "os_version", "site", "owner",
	"criticality", "tags", "warranty_end", "eol_date", "notes"}

// GET /api/assets/export.csv
func (s *Server) exportAssets(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[assetRow](r.Context(), s.db, assetSelect+` ORDER BY lower(a.name)`)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netventory-assets-`+time.Now().Format("2006-01-02")+`.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	cw := csv.NewWriter(w)
	_ = cw.Write(assetCSVHeader)
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	for _, a := range rows {
		rec := []string{a.Name, a.Type, a.Status, a.Hostname, a.FQDN, deref(a.PrimaryIP), a.Vendor, a.Model, a.Serial, a.OS, a.OSVersion,
			deref(a.SiteName), a.Owner, a.Criticality, strings.Join(a.Tags, ";"), deref(a.WarrantyEnd), deref(a.EOLDate), a.Notes}
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		_ = cw.Write(rec)
	}
	cw.Flush()
	audit.Log(r.Context(), s.db, actor(r), "asset.exported", "asset", "", fmt.Sprintf("%d assets", len(rows)), nil)
	return cw.Error()
}

type importResult struct {
	Created int           `json:"created"`
	Updated int           `json:"updated"`
	Skipped int           `json:"skipped"`
	Errors  []importError `json:"errors"`
	DryRun  bool          `json:"dry_run"`
}

type importError struct {
	Line    int    `json:"line"`
	Message string `json:"message"`
}

func readCSV(r *http.Request) ([]map[string]string, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &apiError{http.StatusRequestEntityTooLarge, "too_large", "file too large (max 8 MB)"}
		}
		return nil, err
	}
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")) // BOM
	delim := ','
	if first, _, _ := bytes.Cut(body, []byte("\n")); bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) {
		delim = ';' // German Excel exports
	}
	cr := csv.NewReader(bytes.NewReader(body))
	cr.Comma = delim
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = false
	header, err := cr.Read()
	if err != nil {
		return nil, errBad("invalid_csv", "cannot read header line")
	}
	for i := range header {
		header[i] = strings.ToLower(strings.TrimSpace(header[i]))
	}
	var out []map[string]string
	for line := 2; ; line++ {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errBad("invalid_csv", fmt.Sprintf("line %d: %v", line, err))
		}
		if len(out) >= 20000 {
			return nil, errBad("too_many_rows", "max 20000 rows per import")
		}
		m := map[string]string{"_line": fmt.Sprint(line)}
		for i, v := range rec {
			if i < len(header) {
				m[header[i]] = strings.TrimSpace(strings.TrimPrefix(v, "'"))
			}
		}
		out = append(out, m)
	}
	return out, nil
}

var validAssetTypes = []string{"server", "vm", "client", "switch", "router", "firewall", "access_point", "storage", "printer", "iot", "cloud_resource", "hypervisor", "container", "phone", "other"}

// POST /api/assets/import?dry_run=1 (body: CSV). Matches existing assets by serial, then name.
func (s *Server) importAssets(w http.ResponseWriter, r *http.Request) error {
	rows, err := readCSV(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	dry := r.URL.Query().Get("dry_run") == "1"
	res := importResult{DryRun: dry, Errors: []importError{}}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sites := map[string]string{}
	srows, _ := tx.Query(ctx, `SELECT lower(name), id::text FROM sites`)
	for srows.Next() {
		var n, id string
		if srows.Scan(&n, &id) == nil {
			sites[n] = id
		}
	}
	srows.Close()
	for _, row := range rows {
		line := 0
		_, _ = fmt.Sscan(row["_line"], &line)
		fail := func(msg string) { res.Errors = append(res.Errors, importError{line, msg}); res.Skipped++ }
		name := row["name"]
		if name == "" {
			fail("name missing")
			continue
		}
		typ := strings.ToLower(row["type"])
		if typ == "" {
			typ = "other"
		}
		if !slices.Contains(validAssetTypes, typ) {
			fail("unknown type " + typ)
			continue
		}
		status := strings.ToLower(row["status"])
		if status == "" {
			status = "active"
		}
		crit := strings.ToLower(row["criticality"])
		if crit == "" {
			crit = "medium"
		}
		var siteID any
		if sn := strings.ToLower(row["site"]); sn != "" {
			id, ok := sites[sn]
			if !ok {
				if dry {
					id = "00000000-0000-0000-0000-000000000000"
				} else if err := tx.QueryRow(ctx, `INSERT INTO sites(name) VALUES ($1) RETURNING id::text`, row["site"]).Scan(&id); err != nil {
					return err
				}
				sites[sn] = id
			}
			if !dry {
				siteID = id
			}
		}
		dates := map[string]any{}
		bad := false
		for _, k := range []string{"warranty_end", "eol_date"} {
			if v := row[k]; v != "" {
				t, err := parseDate(v)
				if err != nil {
					fail(k + ": expected YYYY-MM-DD or DD.MM.YYYY")
					bad = true
					break
				}
				dates[k] = t
			} else {
				dates[k] = nil
			}
		}
		if bad {
			continue
		}
		var ip netip.Addr
		if v := row["ip"]; v != "" {
			a, err := netip.ParseAddr(strings.Split(v, "/")[0])
			if err != nil {
				fail("invalid ip " + v)
				continue
			}
			ip = a.Unmap()
		}
		tags := []string{}
		for _, t := range strings.FieldsFunc(row["tags"], func(r rune) bool { return r == ';' || r == ',' || r == '|' }) {
			if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
				tags = append(tags, t)
			}
		}
		var existing string
		err := tx.QueryRow(ctx, `SELECT id::text FROM assets WHERE ($1 <> '' AND lower(serial)=lower($1)) OR lower(name)=lower($2) ORDER BY (lower(serial)=lower($1)) DESC LIMIT 1`,
			row["serial"], name).Scan(&existing)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		sp := fmt.Sprintf("sp%d", line)
		if _, err := tx.Exec(ctx, "SAVEPOINT "+sp); err != nil {
			return err
		}
		var id string
		if existing == "" {
			err = tx.QueryRow(ctx, `INSERT INTO assets(name, type, status, hostname, fqdn, vendor, model, serial, os, os_version, site_id, owner, criticality, tags, warranty_end, eol_date, notes)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::date,$16::date,$17) RETURNING id::text`,
				name, typ, status, row["hostname"], row["fqdn"], row["vendor"], row["model"], row["serial"], row["os"], row["os_version"], siteID, row["owner"], crit, tags,
				dates["warranty_end"], dates["eol_date"], row["notes"]).Scan(&id)
		} else {
			id = existing
			_, err = tx.Exec(ctx, `UPDATE assets SET type=$2, status=$3, hostname=COALESCE(NULLIF($4,''),hostname), fqdn=COALESCE(NULLIF($5,''),fqdn),
				vendor=COALESCE(NULLIF($6,''),vendor), model=COALESCE(NULLIF($7,''),model), serial=COALESCE(NULLIF($8,''),serial), os=COALESCE(NULLIF($9,''),os),
				os_version=COALESCE(NULLIF($10,''),os_version), site_id=COALESCE($11,site_id), owner=COALESCE(NULLIF($12,''),owner), criticality=$13,
				tags=ARRAY(SELECT DISTINCT unnest(tags || $14::text[])), warranty_end=COALESCE($15::date,warranty_end), eol_date=COALESCE($16::date,eol_date),
				notes=COALESCE(NULLIF($17,''),notes), updated_at=now() WHERE id=$1`, id, typ, status, row["hostname"], row["fqdn"], row["vendor"], row["model"], row["serial"],
				row["os"], row["os_version"], siteID, row["owner"], crit, tags, dates["warranty_end"], dates["eol_date"], row["notes"])
		}
		if err == nil && ip.IsValid() {
			_, err = tx.Exec(ctx, `INSERT INTO ip_addresses(address, asset_id, is_primary)
				SELECT $1::inet, $2, NOT EXISTS(SELECT 1 FROM ip_addresses WHERE asset_id=$2 AND is_primary AND ip_is_public(address)=ip_is_public($1::inet))
				WHERE NOT EXISTS(SELECT 1 FROM ip_addresses WHERE asset_id=$2 AND host(address)=$3)`, ip.String(), id, ip.String())
		}
		if err != nil {
			_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+sp)
			fail("invalid value (status/criticality?)")
			continue
		}
		if existing == "" {
			res.Created++
		} else {
			res.Updated++
		}
	}
	if dry {
		writeJSON(w, 200, res)
		return nil
	}
	audit.Log(ctx, tx, actor(r), "asset.imported", "asset", "", fmt.Sprintf("%d created, %d updated", res.Created, res.Updated), res)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, res)
	return nil
}

func parseDate(v string) (string, error) {
	for _, f := range []string{"2006-01-02", "02.01.2006", "2.1.2006", "01/02/2006"} {
		if t, err := time.Parse(f, v); err == nil {
			return t.Format("2006-01-02"), nil
		}
	}
	return "", errors.New("invalid date")
}

// POST /api/prefixes/import – columns: cidr, vrf, vlan, site, purpose, gateway, description
func (s *Server) importPrefixes(w http.ResponseWriter, r *http.Request) error {
	rows, err := readCSV(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	res := importResult{Errors: []importError{}}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, row := range rows {
		line := 0
		_, _ = fmt.Sscan(row["_line"], &line)
		in := prefixInput{CIDR: row["cidr"], Purpose: strings.ToLower(row["purpose"]), Description: row["description"]}
		if g := row["gateway"]; g != "" {
			in.Gateway = &g
		}
		if err := in.validate(); err != nil {
			res.Errors = append(res.Errors, importError{line, err.Error()})
			res.Skipped++
			continue
		}
		var vrf, site, vlan any
		if v := row["vrf"]; v != "" {
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO vrfs(name) VALUES ($1) ON CONFLICT (name) DO UPDATE SET name=EXCLUDED.name RETURNING id::text`, v).Scan(&id); err != nil {
				return err
			}
			vrf = id
		}
		if v := row["site"]; v != "" {
			var id string
			err := tx.QueryRow(ctx, `SELECT id::text FROM sites WHERE lower(name)=lower($1) LIMIT 1`, v).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				err = tx.QueryRow(ctx, `INSERT INTO sites(name) VALUES ($1) RETURNING id::text`, v).Scan(&id)
			}
			if err != nil {
				return err
			}
			site = id
		}
		if v := row["vlan"]; v != "" {
			var vid int
			if _, err := fmt.Sscan(v, &vid); err != nil || vid < 1 || vid > 4094 {
				res.Errors = append(res.Errors, importError{line, "invalid vlan"})
				res.Skipped++
				continue
			}
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO vlans(vid, name, site_id) VALUES ($1::int, 'VLAN ' || $1::int::text, $2::uuid) ON CONFLICT (site_id, vid) DO UPDATE SET vid=EXCLUDED.vid RETURNING id::text`, vid, site).Scan(&id); err != nil {
				return err
			}
			vlan = id
		}
		sp := fmt.Sprintf("sp%d", line)
		_, _ = tx.Exec(ctx, "SAVEPOINT "+sp)
		tag, err := tx.Exec(ctx, `INSERT INTO prefixes(cidr, vrf_id, vlan_id, site_id, purpose, gateway, description) VALUES ($1::cidr,$2,$3,$4,$5,$6::inet,$7)
			ON CONFLICT (vrf_id, cidr) DO UPDATE SET vlan_id=COALESCE(EXCLUDED.vlan_id, prefixes.vlan_id), site_id=COALESCE(EXCLUDED.site_id, prefixes.site_id),
			purpose=COALESCE(NULLIF(EXCLUDED.purpose,''), prefixes.purpose), gateway=COALESCE(EXCLUDED.gateway, prefixes.gateway),
			description=COALESCE(NULLIF(EXCLUDED.description,''), prefixes.description), updated_at=now()
			RETURNING (xmax = 0)`, in.CIDR, vrf, vlan, site, in.Purpose, nullable(in.Gateway), in.Description)
		if err != nil {
			_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT "+sp)
			res.Errors = append(res.Errors, importError{line, "invalid value (purpose?)"})
			res.Skipped++
			continue
		}
		_ = tag
		res.Created++
	}
	audit.Log(ctx, tx, actor(r), "prefix.imported", "prefix", "", fmt.Sprintf("%d prefixes", res.Created), nil)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, res)
	return nil
}
