package httpapi

import (
	"net/http"
	"strings"
	"time"

	"netventory/internal/audit"
)

// ---------------------------------------------------------------- dashboard dismissals

type dismissedRow struct {
	Code      string    `json:"code" db:"code"`
	Key       string    `json:"key" db:"item_key"`
	Label     string    `json:"label" db:"label"`
	CreatedBy string    `json:"created_by" db:"created_by"`
	CreatedAt time.Time `json:"created_at" db:"created_at"`
}

// GET /api/dashboard/dismissed
func (s *Server) listDismissed(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[dismissedRow](r.Context(), s.db, `SELECT code, item_key, label, created_by, created_at FROM dismissed_issues ORDER BY code, created_at DESC`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

// POST /api/dashboard/dismissed {"code": "no_owner", "key": "<asset id>", "label": "web01"}
func (s *Server) dismissIssue(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Code  string `json:"code"`
		Key   string `json:"key"`
		Label string `json:"label"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	in.Code, in.Key = strings.TrimSpace(in.Code), strings.TrimSpace(in.Key)
	if in.Code == "" || len(in.Code) > 64 || in.Key == "" || len(in.Key) > 200 {
		return errBad("invalid_issue", "code and key are required")
	}
	ctx := r.Context()
	a := actor(r)
	if _, err := s.db.Exec(ctx, `INSERT INTO dismissed_issues(code, item_key, label, created_by) VALUES ($1,$2,$3,$4)
		ON CONFLICT (code, item_key) DO UPDATE SET label=EXCLUDED.label`, in.Code, in.Key, truncate(in.Label, 200), a.Username); err != nil {
		return err
	}
	audit.Log(ctx, s.db, a, "issue.dismissed", "issue", in.Code, in.Code+": "+truncate(in.Label, 200), in)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// DELETE /api/dashboard/dismissed?code=no_owner&key=<id>
func (s *Server) restoreIssue(w http.ResponseWriter, r *http.Request) error {
	code, key := r.URL.Query().Get("code"), r.URL.Query().Get("key")
	ctx := r.Context()
	tag, err := s.db.Exec(ctx, `DELETE FROM dismissed_issues WHERE code=$1 AND item_key=$2`, code, key)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	audit.Log(ctx, s.db, actor(r), "issue.restored", "issue", code, code+": "+key, nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

// ---------------------------------------------------------------- global IP ignore list

type ignoredNetRow struct {
	Network     string    `json:"network" db:"network"`
	Description string    `json:"description" db:"description"`
	CreatedBy   string    `json:"created_by" db:"created_by"`
	CreatedAt   time.Time `json:"created_at" db:"created_at"`
	Matches     int       `json:"matches" db:"matches"`
}

// GET /api/ignored-networks
func (s *Server) listIgnoredNetworks(w http.ResponseWriter, r *http.Request) error {
	rows, err := list[ignoredNetRow](r.Context(), s.db, `SELECT n.network::text, n.description, n.created_by, n.created_at,
		(SELECT count(*) FROM ip_addresses i WHERE i.address <<= n.network)::int AS matches
		FROM ignored_networks n ORDER BY n.network`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

// POST /api/ignored-networks {"network": "172.17.0.0/16", "description": "Docker bridge"}
// Existing data-source addresses inside the network are removed right away;
// connector syncs drop them from every record from now on.
func (s *Server) addIgnoredNetwork(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Network     string `json:"network"`
		Description string `json:"description"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	p, err := parseHiddenNetwork(in.Network)
	if err != nil {
		return err
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	a := actor(r)
	if _, err := tx.Exec(ctx, `INSERT INTO ignored_networks(network, description, created_by) VALUES ($1::cidr,$2,$3)
		ON CONFLICT (network) DO UPDATE SET description=EXCLUDED.description`, p.String(), truncate(in.Description, 200), a.Username); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM ip_addresses WHERE source_record_id IS NOT NULL AND address <<= $1::cidr`, p.String())
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE assets SET primary_address=CASE WHEN primary_address <<= $1::cidr THEN NULL ELSE primary_address END,
		primary_public_address=CASE WHEN primary_public_address <<= $1::cidr THEN NULL ELSE primary_public_address END
		WHERE primary_address <<= $1::cidr OR primary_public_address <<= $1::cidr`, p.String()); err != nil {
		return err
	}
	audit.Log(ctx, tx, a, "ipignore.added", "setting", "ignored_networks", p.String(), map[string]any{"description": in.Description, "removed": tag.RowsAffected()})
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"network": p.String(), "removed": tag.RowsAffected()})
	return nil
}

// DELETE /api/ignored-networks?network=172.17.0.0/16 – addresses come back with the next inventory.
func (s *Server) deleteIgnoredNetwork(w http.ResponseWriter, r *http.Request) error {
	p, err := parseHiddenNetwork(r.URL.Query().Get("network"))
	if err != nil {
		return err
	}
	ctx := r.Context()
	tag, err := s.db.Exec(ctx, `DELETE FROM ignored_networks WHERE network=$1::cidr`, p.String())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound()
	}
	audit.Log(ctx, s.db, actor(r), "ipignore.removed", "setting", "ignored_networks", p.String(), nil)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}
