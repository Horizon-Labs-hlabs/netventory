package engine

import (
	"context"
	"math"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// Accrual is what a resource cost in one calendar month.
type Accrual struct {
	Month     time.Time // first day of the month, UTC
	Hours     int
	AmountNet float64
	Estimated bool // before Netventory first saw the resource
}

// maxAccrualMonths bounds how far back a resource's history is estimated.
const maxAccrualMonths = 120

// Accruals computes the monthly charges of a resource from the start of its
// billing (cost.Since, else firstSeen) until now: every started hour is
// billed at the hourly price, each item capped at its monthly price. Items
// without an hourly price cost their monthly price in every started month.
func Accruals(cost *connector.Cost, firstSeen, now time.Time) []Accrual {
	if cost == nil || cost.MonthlyNet <= 0 {
		return nil
	}
	start := firstSeen
	if t, err := time.Parse(time.RFC3339, cost.Since); err == nil && t.Before(firstSeen) {
		start = t
	}
	start, now = start.UTC(), now.UTC()
	if !start.Before(now) {
		return nil
	}
	first := time.Date(start.Year(), start.Month(), 1, 0, 0, 0, 0, time.UTC)
	if limit := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -maxAccrualMonths+1, 0); first.Before(limit) {
		first = limit
	}
	seen := time.Date(firstSeen.UTC().Year(), firstSeen.UTC().Month(), 1, 0, 0, 0, 0, time.UTC)
	var out []Accrual
	for m := first; m.Before(now); m = m.AddDate(0, 1, 0) {
		from, to := m, m.AddDate(0, 1, 0)
		if start.After(from) {
			from = start
		}
		if now.Before(to) {
			to = now
		}
		hours := int(math.Ceil(to.Sub(from).Hours()))
		if hours <= 0 {
			continue
		}
		out = append(out, Accrual{Month: m, Hours: hours, AmountNet: charge(cost, hours), Estimated: m.Before(seen)})
	}
	return out
}

func charge(cost *connector.Cost, hours int) float64 {
	items := cost.Items
	if len(items) == 0 {
		items = []connector.CostItem{{MonthlyNet: cost.MonthlyNet, HourlyNet: cost.MonthlyNet / 730}}
	}
	var sum float64
	for _, it := range items {
		if it.HourlyNet > 0 {
			sum += math.Min(float64(hours)*it.HourlyNet, it.MonthlyNet)
		} else {
			sum += it.MonthlyNet
		}
	}
	return math.Round(sum*10000) / 10000
}

// storeAccruals writes the months of one record. Months before the previous
// one are final once written (they keep the price of their time); the
// current and the previous month follow the latest run.
func storeAccruals(ctx context.Context, tx pgx.Tx, recordID string, list []Accrual) error {
	for _, a := range list {
		if _, err := tx.Exec(ctx, `INSERT INTO cost_accruals(source_record_id, month, hours, amount_net, estimated) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (source_record_id, month) DO UPDATE SET hours=EXCLUDED.hours, amount_net=EXCLUDED.amount_net, estimated=EXCLUDED.estimated, updated_at=now()
			WHERE cost_accruals.month >= (date_trunc('month', now()) - interval '1 month')::date`,
			recordID, a.Month, a.Hours, a.AmountNet, a.Estimated); err != nil {
			return err
		}
	}
	return nil
}
