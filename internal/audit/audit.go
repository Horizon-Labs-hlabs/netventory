// Package audit writes append-only audit entries.
package audit

import (
	"context"
	"encoding/json"
	"log/slog"

	"github.com/jackc/pgx/v5/pgconn"
)

type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

type Actor struct {
	UserID   string
	Username string
	IP       string
}

var System = Actor{Username: "system"}

// Log records an action. diff may be nil or any JSON-serialisable value;
// secret fields must never be passed in.
func Log(ctx context.Context, db Execer, a Actor, action, entityType, entityID, summary string, diff any) {
	var d []byte
	if diff != nil {
		d, _ = json.Marshal(diff)
	}
	var uid any
	if a.UserID != "" {
		uid = a.UserID
	}
	if _, err := db.Exec(ctx, `INSERT INTO audit_log(user_id, username, ip, action, entity_type, entity_id, summary, diff)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, uid, a.Username, a.IP, action, entityType, entityID, summary, d); err != nil {
		slog.Error("audit log write failed", "action", action, "err", err)
	}
}

// Diff returns {field: [old, new]} for changed keys.
func Diff(before, after map[string]any) map[string][2]any {
	out := map[string][2]any{}
	for k, nv := range after {
		ov := before[k]
		bo, _ := json.Marshal(ov)
		bn, _ := json.Marshal(nv)
		if string(bo) != string(bn) {
			out[k] = [2]any{ov, nv}
		}
	}
	return out
}
