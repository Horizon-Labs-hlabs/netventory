package httpapi

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"netventory/internal/audit"
)

// Cost planning: budgets per year and category, planned cost items that can
// be assigned to assets, and the costs cloud sources report per resource.
// All amounts are net; the UI adds VAT when the settings ask for it.

var costCategories = []string{"hardware", "software", "cloud", "subscription", "other"}

type costItemAsset struct {
	AssetID string  `json:"asset_id"`
	Name    string  `json:"name,omitempty"`
	Share   float64 `json:"share"`
}

type costItem struct {
	ID        string          `json:"id" db:"id"`
	Name      string          `json:"name" db:"name"`
	Category  string          `json:"category" db:"category"`
	Kind      string          `json:"kind" db:"kind"`
	Amount    float64         `json:"amount" db:"amount"`
	Interval  string          `json:"interval" db:"interval"`
	StartDate string          `json:"start_date" db:"start_date"`
	EndDate   *string         `json:"end_date" db:"end_date"`
	Vendor    string          `json:"vendor" db:"vendor"`
	Notes     string          `json:"notes" db:"notes"`
	Assets    json.RawMessage `json:"-" db:"assets"`
	AssetList []costItemAsset `json:"assets" db:"-"`
	Monthly   float64         `json:"monthly" db:"-"`
	YearTotal float64         `json:"year_total" db:"-"`
}

const costItemSelect = `SELECT i.id::text, i.name, i.category, i.kind, i.amount::float8 AS amount, i.interval,
	to_char(i.start_date,'YYYY-MM-DD') AS start_date, to_char(i.end_date,'YYYY-MM-DD') AS end_date, i.vendor, i.notes,
	coalesce((SELECT jsonb_agg(jsonb_build_object('asset_id', x.asset_id, 'name', a.name, 'share', x.share::float8) ORDER BY a.name)
		FROM cost_item_assets x JOIN assets a ON a.id=x.asset_id WHERE x.cost_item_id=i.id), '[]'::jsonb) AS assets
	FROM cost_items i`

func parseDay(s string) (time.Time, bool) {
	t, err := time.Parse(time.DateOnly, s)
	return t, err == nil
}

// charges returns what an item costs in each month of a year: monthly items
// in every running month, quarterly and yearly ones every 3 / 12 months from
// their start, one-time items in their start month.
func (it *costItem) charges(year int) [12]float64 {
	var out [12]float64
	start, ok := parseDay(it.StartDate)
	if !ok {
		return out
	}
	var end time.Time
	if it.EndDate != nil {
		end, _ = parseDay(*it.EndDate)
	}
	startMonth := start.Year()*12 + int(start.Month()) - 1
	for m := range 12 {
		first := time.Date(year, time.Month(m+1), 1, 0, 0, 0, 0, time.UTC)
		if first.AddDate(0, 1, -1).Before(time.Date(start.Year(), start.Month(), 1, 0, 0, 0, 0, time.UTC)) || (!end.IsZero() && first.After(end)) {
			continue
		}
		n := year*12 + m - startMonth
		switch it.Interval {
		case "month":
			out[m] = it.Amount
		case "quarter":
			if n%3 == 0 {
				out[m] = it.Amount
			}
		case "year":
			if n%12 == 0 {
				out[m] = it.Amount
			}
		case "once":
			if n == 0 {
				out[m] = it.Amount
			}
		}
	}
	return out
}

func (it *costItem) monthly() float64 {
	switch it.Interval {
	case "month":
		return it.Amount
	case "quarter":
		return it.Amount / 3
	case "year":
		return it.Amount / 12
	}
	return 0
}

func sum12(a [12]float64) float64 {
	var s float64
	for _, v := range a {
		s += v
	}
	return s
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }

func yearParam(r *http.Request) (int, error) {
	y := time.Now().Year()
	if v := r.URL.Query().Get("year"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 2000 || n > 2100 {
			return 0, errBad("invalid_year", "year must be 2000–2100")
		}
		y = n
	}
	return y, nil
}

func (s *Server) loadCostItems(ctx context.Context, year int) ([]costItem, error) {
	items, err := list[costItem](ctx, s.db, costItemSelect+` ORDER BY i.category, lower(i.name)`)
	if err != nil {
		return nil, err
	}
	for i := range items {
		it := &items[i]
		_ = json.Unmarshal(it.Assets, &it.AssetList)
		if it.AssetList == nil {
			it.AssetList = []costItemAsset{}
		}
		it.Monthly = round2(it.monthly())
		it.YearTotal = round2(sum12(it.charges(year)))
	}
	return items, nil
}

// GET /api/cost-items?year=
func (s *Server) listCostItems(w http.ResponseWriter, r *http.Request) error {
	year, err := yearParam(r)
	if err != nil {
		return err
	}
	items, err := s.loadCostItems(r.Context(), year)
	if err != nil {
		return err
	}
	writeJSON(w, 200, items)
	return nil
}

type costItemInput struct {
	Name      string          `json:"name"`
	Category  string          `json:"category"`
	Kind      string          `json:"kind"`
	Amount    float64         `json:"amount"`
	Interval  string          `json:"interval"`
	StartDate string          `json:"start_date"`
	EndDate   *string         `json:"end_date"`
	Vendor    string          `json:"vendor"`
	Notes     string          `json:"notes"`
	Assets    []costItemAsset `json:"assets"`
}

func (in *costItemInput) validate() error {
	in.Name, in.Vendor = strings.TrimSpace(in.Name), strings.TrimSpace(in.Vendor)
	if in.Name == "" || len(in.Name) > 200 || len(in.Vendor) > 200 || len(in.Notes) > 5000 {
		return errBad("invalid_name", "name required (max 200), vendor max 200, notes max 5000")
	}
	if in.Kind == "" {
		in.Kind = "fixed"
	}
	if !slices.Contains(costCategories, in.Category) || (in.Kind != "fixed" && in.Kind != "variable") ||
		!slices.Contains([]string{"month", "quarter", "year", "once"}, in.Interval) {
		return errBad("invalid_value", "unknown category, kind or interval")
	}
	if math.IsNaN(in.Amount) || in.Amount < 0 || in.Amount > 1e10 {
		return errBad("invalid_amount", "amount must be between 0 and 10,000,000,000")
	}
	start, ok := parseDay(in.StartDate)
	if !ok {
		return errBad("invalid_date", "start date required (YYYY-MM-DD)")
	}
	if in.EndDate != nil && *in.EndDate == "" {
		in.EndDate = nil
	}
	if in.EndDate != nil {
		if end, ok := parseDay(*in.EndDate); !ok || end.Before(start) {
			return errBad("invalid_date", "end date must be a date on or after the start")
		}
	}
	if len(in.Assets) > 1000 {
		return errBad("invalid_value", "at most 1000 assets")
	}
	seen := map[string]bool{}
	for i := range in.Assets {
		a := &in.Assets[i]
		if !uuidRe.MatchString(a.AssetID) || seen[a.AssetID] {
			return errBad("invalid_asset", "invalid or duplicate asset")
		}
		seen[a.AssetID] = true
		if a.Share == 0 {
			a.Share = 100
		}
		if a.Share < 0 || a.Share > 100 {
			return errBad("invalid_share", "share must be between 0 and 100 %")
		}
	}
	return nil
}

// POST /api/cost-items, PUT /api/cost-items/{id}
func (s *Server) saveCostItem(w http.ResponseWriter, r *http.Request) error {
	var in costItemInput
	if err := decode(r, &in); err != nil {
		return err
	}
	if err := in.validate(); err != nil {
		return err
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id := r.PathValue("id")
	created := id == ""
	if created {
		if err := tx.QueryRow(ctx, `INSERT INTO cost_items(name, category, kind, amount, interval, start_date, end_date, vendor, notes, created_by)
			VALUES ($1,$2,$3,$4,$5,$6::date,$7::date,$8,$9,$10) RETURNING id::text`,
			in.Name, in.Category, in.Kind, in.Amount, in.Interval, in.StartDate, in.EndDate, in.Vendor, in.Notes, actor(r).Username).Scan(&id); err != nil {
			return err
		}
	} else {
		tag, err := tx.Exec(ctx, `UPDATE cost_items SET name=$2, category=$3, kind=$4, amount=$5, interval=$6, start_date=$7::date, end_date=$8::date,
			vendor=$9, notes=$10, updated_at=now() WHERE id=$1`, id, in.Name, in.Category, in.Kind, in.Amount, in.Interval, in.StartDate, in.EndDate, in.Vendor, in.Notes)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound()
		}
		if _, err := tx.Exec(ctx, `DELETE FROM cost_item_assets WHERE cost_item_id=$1`, id); err != nil {
			return err
		}
	}
	for _, a := range in.Assets {
		if _, err := tx.Exec(ctx, `INSERT INTO cost_item_assets(cost_item_id, asset_id, share) VALUES ($1,$2,$3)`, id, a.AssetID, a.Share); err != nil {
			return err
		}
	}
	action := "cost_item.updated"
	if created {
		action = "cost_item.created"
	}
	audit.Log(ctx, tx, actor(r), action, "cost_item", id, in.Name, in)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	status := 200
	if created {
		status = 201
	}
	writeJSON(w, status, map[string]string{"id": id})
	return nil
}

func (s *Server) deleteCostItem(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	var name string
	if err := s.db.QueryRow(r.Context(), `DELETE FROM cost_items WHERE id=$1 RETURNING name`, id).Scan(&name); err != nil {
		return err
	}
	audit.Log(r.Context(), s.db, actor(r), "cost_item.deleted", "cost_item", id, name, nil)
	w.WriteHeader(http.StatusNoContent)
	return nil
}

type budgetRow struct {
	Category string  `json:"category" db:"category"`
	Amount   float64 `json:"amount" db:"amount"`
	Notes    string  `json:"notes" db:"notes"`
}

// PUT /api/budgets {"year": 2027, "budgets": [{category, amount, notes}]}
// replaces the budgets of a year; categories left out have none.
func (s *Server) putBudgets(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Year    int         `json:"year"`
		Budgets []budgetRow `json:"budgets"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Year < 2000 || in.Year > 2100 {
		return errBad("invalid_year", "year must be 2000–2100")
	}
	seen := map[string]bool{}
	for _, b := range in.Budgets {
		if !slices.Contains(costCategories, b.Category) || seen[b.Category] || math.IsNaN(b.Amount) || b.Amount < 0 || b.Amount > 1e12 || len(b.Notes) > 2000 {
			return errBad("invalid_value", "invalid budget for "+b.Category)
		}
		seen[b.Category] = true
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM budgets WHERE year=$1`, in.Year); err != nil {
		return err
	}
	for _, b := range in.Budgets {
		if _, err := tx.Exec(ctx, `INSERT INTO budgets(year, category, amount, notes) VALUES ($1,$2,$3,$4)`, in.Year, b.Category, b.Amount, b.Notes); err != nil {
			return err
		}
	}
	audit.Log(ctx, tx, actor(r), "budgets.updated", "budget", strconv.Itoa(in.Year), strconv.Itoa(in.Year), in.Budgets)
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}

type costCategory struct {
	Category    string      `json:"category"`
	Budget      *float64    `json:"budget"`
	BudgetNotes string      `json:"budget_notes"`
	Planned     [12]float64 `json:"planned"`
	// Sources: what cloud sources cost (actual for past months, the current
	// monthly price for the running and later months). Cloud only.
	Sources [12]float64 `json:"sources"`
	Total   float64     `json:"total"`
}

type costSource struct {
	ID         string  `json:"id" db:"id"`
	Name       string  `json:"name" db:"name"`
	Kind       string  `json:"kind" db:"kind"`
	Resources  int     `json:"resources" db:"resources"`
	Monthly    float64 `json:"monthly" db:"monthly"`
	YearActual float64 `json:"year_actual" db:"-"`
}

// GET /api/costs?year= – plan against actual per category and month.
func (s *Server) costOverview(w http.ResponseWriter, r *http.Request) error {
	year, err := yearParam(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	st := s.loadSettings(r)
	items, err := s.loadCostItems(ctx, year)
	if err != nil {
		return err
	}
	cats := map[string]*costCategory{}
	out := make([]*costCategory, 0, len(costCategories))
	for _, c := range costCategories {
		cats[c] = &costCategory{Category: c}
		out = append(out, cats[c])
	}
	budgets, err := list[struct {
		Category string  `db:"category"`
		Amount   float64 `db:"amount"`
		Notes    string  `db:"notes"`
	}](ctx, s.db, `SELECT category, amount::float8 AS amount, notes FROM budgets WHERE year=$1`, year)
	if err != nil {
		return err
	}
	for _, b := range budgets {
		v := b.Amount
		cats[b.Category].Budget, cats[b.Category].BudgetNotes = &v, b.Notes
	}
	for i := range items {
		ch := items[i].charges(year)
		for m := range 12 {
			cats[items[i].Category].Planned[m] += ch[m]
		}
	}
	// Current monthly price per source (a price entered on the asset scales its records).
	sources, err := list[costSource](ctx, s.db, `SELECT c.id::text AS id, c.name, c.kind, count(*)::int AS resources,
		sum((sr.data->'cost'->>'monthly_net')::numeric * coalesce(a.cost_override / nullif(asset_cost_source(a.id), 0), 1))::float8 AS monthly
		FROM source_records sr JOIN connectors c ON c.id=sr.connector_id LEFT JOIN assets a ON a.id=sr.asset_id
		WHERE NOT sr.gone AND sr.data ? 'cost' GROUP BY c.id, c.name, c.kind ORDER BY c.name`)
	if err != nil {
		return err
	}
	type accRow struct {
		Month     int     `db:"month"`
		Connector string  `db:"connector"`
		Amount    float64 `db:"amount"`
	}
	acc, err := list[accRow](ctx, s.db, `SELECT extract(month FROM ca.month)::int AS month, sr.connector_id::text AS connector,
		sum(ca.amount_net * coalesce(a.cost_override / nullif(asset_cost_source(a.id), 0), 1))::float8 AS amount
		FROM cost_accruals ca JOIN source_records sr ON sr.id=ca.source_record_id LEFT JOIN assets a ON a.id=sr.asset_id
		WHERE ca.month >= make_date($1, 1, 1) AND ca.month < make_date($1 + 1, 1, 1) GROUP BY 1, 2`, year)
	if err != nil {
		return err
	}
	var actual [12]float64
	bySource := map[string]float64{}
	for _, a := range acc {
		if a.Month >= 1 && a.Month <= 12 {
			actual[a.Month-1] += a.Amount
			bySource[a.Connector] += a.Amount
		}
	}
	var monthlyNow float64
	for i := range sources {
		monthlyNow += sources[i].Monthly
		sources[i].Monthly = round2(sources[i].Monthly)
		sources[i].YearActual = round2(bySource[sources[i].ID])
	}
	now := time.Now()
	current := 0 // month (1–12) running now, 0 if the year is not the current one
	if now.Year() == year {
		current = int(now.Month())
	}
	cloud := cats["cloud"]
	for m := range 12 {
		switch {
		case year < now.Year() || (current > 0 && m+1 < current):
			cloud.Sources[m] = actual[m]
		case current > 0 && m+1 == current:
			cloud.Sources[m] = math.Max(actual[m], monthlyNow)
		default:
			cloud.Sources[m] = monthlyNow
		}
	}
	var total, budgetTotal float64
	for _, c := range out {
		for m := range 12 {
			c.Planned[m], c.Sources[m] = round2(c.Planned[m]), round2(c.Sources[m])
		}
		c.Total = round2(sum12(c.Planned) + sum12(c.Sources))
		total += c.Total
		if c.Budget != nil {
			budgetTotal += *c.Budget
		}
	}
	writeJSON(w, 200, map[string]any{"year": year, "current_month": current, "currency": st.CostsCurrency, "gross": st.CostsGross,
		"vat_rate": st.CostsVATRate, "categories": out, "sources": sources, "monthly_sources": round2(monthlyNow),
		"total": round2(total), "budget_total": round2(budgetTotal)})
	return nil
}

// GET /api/costs/resources – every resource a source reports a price for.
func (s *Server) costResources(w http.ResponseWriter, r *http.Request) error {
	type res struct {
		RecordID  string          `json:"record_id" db:"record_id"`
		AssetID   *string         `json:"asset_id" db:"asset_id"`
		AssetName *string         `json:"asset_name" db:"asset_name"`
		Name      string          `json:"name" db:"name"`
		Model     string          `json:"model" db:"model"`
		Source    string          `json:"source" db:"source"`
		Kind      string          `json:"kind" db:"kind"`
		Monthly   float64         `json:"monthly" db:"monthly"`
		Override  *float64        `json:"cost_override" db:"cost_override"`
		Accrued   float64         `json:"accrued" db:"accrued"`
		Cost      json.RawMessage `json:"cost" db:"cost"`
	}
	rows, err := list[res](r.Context(), s.db, `SELECT sr.id::text AS record_id, sr.asset_id::text AS asset_id, a.name AS asset_name,
		coalesce(sr.data->>'name','') AS name, coalesce(sr.data->>'model','') AS model, c.name AS source, c.kind,
		((sr.data->'cost'->>'monthly_net')::numeric * coalesce(a.cost_override / nullif(asset_cost_source(a.id), 0), 1))::float8 AS monthly,
		a.cost_override::float8 AS cost_override,
		coalesce((SELECT sum(ca.amount_net) FROM cost_accruals ca WHERE ca.source_record_id=sr.id), 0)::float8
			* coalesce(a.cost_override / nullif(asset_cost_source(a.id), 0), 1)::float8 AS accrued,
		sr.data->'cost' AS cost
		FROM source_records sr JOIN connectors c ON c.id=sr.connector_id LEFT JOIN assets a ON a.id=sr.asset_id
		WHERE NOT sr.gone AND sr.data ? 'cost' ORDER BY 8 DESC, 4`)
	if err != nil {
		return err
	}
	writeJSON(w, 200, rows)
	return nil
}

// GET /api/assets/{id}/costs – price, history and assigned cost items.
func (s *Server) assetCosts(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id := r.PathValue("id")
	type head struct {
		Override *float64 `json:"cost_override" db:"cost_override"`
		Source   *float64 `json:"source_monthly" db:"source_monthly"`
		Monthly  *float64 `json:"monthly" db:"monthly"`
		Accrued  *float64 `json:"accrued" db:"accrued"`
	}
	h, err := one[head](ctx, s.db, `SELECT cost_override::float8 AS cost_override, asset_cost_source(id)::float8 AS source_monthly,
		asset_cost_monthly(id)::float8 AS monthly, asset_cost_accrued(id)::float8 AS accrued FROM assets WHERE id=$1`, id)
	if err != nil {
		return err
	}
	type rec struct {
		RecordID string          `json:"record_id" db:"record_id"`
		Source   string          `json:"source" db:"source"`
		Kind     string          `json:"kind" db:"kind"`
		Name     string          `json:"name" db:"name"`
		Cost     json.RawMessage `json:"cost" db:"cost"`
	}
	recs, err := list[rec](ctx, s.db, `SELECT sr.id::text AS record_id, c.name AS source, c.kind, coalesce(sr.data->>'name','') AS name, sr.data->'cost' AS cost
		FROM source_records sr JOIN connectors c ON c.id=sr.connector_id WHERE sr.asset_id=$1 AND NOT sr.gone AND sr.data ? 'cost' ORDER BY c.name`, id)
	if err != nil {
		return err
	}
	type month struct {
		Month     string  `json:"month" db:"month"`
		Amount    float64 `json:"amount" db:"amount"`
		Estimated bool    `json:"estimated" db:"estimated"`
	}
	months, err := list[month](ctx, s.db, `SELECT to_char(ca.month,'YYYY-MM') AS month,
		(sum(ca.amount_net) * coalesce((SELECT a.cost_override / nullif(asset_cost_source(a.id), 0) FROM assets a WHERE a.id=$1), 1))::float8 AS amount,
		bool_or(ca.estimated) AS estimated
		FROM cost_accruals ca JOIN source_records sr ON sr.id=ca.source_record_id WHERE sr.asset_id=$1 GROUP BY ca.month ORDER BY ca.month DESC LIMIT 36`, id)
	if err != nil {
		return err
	}
	type item struct {
		ID        string  `json:"id" db:"id"`
		Name      string  `json:"name" db:"name"`
		Category  string  `json:"category" db:"category"`
		Amount    float64 `json:"amount" db:"amount"`
		Interval  string  `json:"interval" db:"interval"`
		Share     float64 `json:"share" db:"share"`
		Monthly   float64 `json:"monthly" db:"monthly"`
		StartDate string  `json:"start_date" db:"start_date"`
		EndDate   *string `json:"end_date" db:"end_date"`
		Running   bool    `json:"running" db:"running"`
	}
	items, err := list[item](ctx, s.db, `SELECT i.id::text, i.name, i.category, i.amount::float8 AS amount, i.interval, x.share::float8 AS share,
		(cost_item_monthly(i.amount, i.interval) * x.share / 100)::float8 AS monthly,
		to_char(i.start_date,'YYYY-MM-DD') AS start_date, to_char(i.end_date,'YYYY-MM-DD') AS end_date,
		(i.start_date <= current_date AND (i.end_date IS NULL OR i.end_date >= current_date)) AS running
		FROM cost_item_assets x JOIN cost_items i ON i.id=x.cost_item_id WHERE x.asset_id=$1 ORDER BY i.name`, id)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"cost_override": h.Override, "source_monthly": h.Source, "monthly": h.Monthly, "accrued": h.Accrued,
		"records": recs, "months": months, "items": items})
	return nil
}

// PUT /api/assets/{id}/cost-override {"cost_override": 12.5 | null}
func (s *Server) setCostOverride(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CostOverride *float64 `json:"cost_override"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if v := in.CostOverride; v != nil && (math.IsNaN(*v) || *v < 0 || *v > 1e8) {
		return errBad("invalid_amount", "price must be between 0 and 100,000,000")
	}
	ctx := r.Context()
	id := r.PathValue("id")
	var name string
	if err := s.db.QueryRow(ctx, `UPDATE assets SET cost_override=$2, updated_at=now() WHERE id=$1 RETURNING name`, id, in.CostOverride).Scan(&name); err != nil {
		return err
	}
	audit.Log(ctx, s.db, actor(r), "asset.cost_override", "asset", id, name, in)
	writeJSON(w, 200, map[string]string{"status": "ok"})
	return nil
}
