package engine

import (
	"math"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func TestAccruals(t *testing.T) {
	cost := &connector.Cost{Since: "2026-10-31T23:30:00Z"}
	cost.AddItem(connector.CostItem{Kind: "server", MonthlyNet: 5.49, HourlyNet: 0.0088})
	cost.AddItem(connector.CostItem{Kind: "ipv4", MonthlyNet: 0.5, HourlyNet: 0.0008})
	cost.AddItem(connector.CostItem{Kind: "snapshot", MonthlyNet: 0.2})
	firstSeen := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	got := Accruals(cost, firstSeen, now)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	// October: one started hour, estimated (before the first sighting).
	if a := got[0]; !a.Month.Equal(time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)) || a.Hours != 1 || !a.Estimated || !near(a.AmountNet, 0.0088+0.0008+0.2) {
		t.Errorf("october: %+v", a)
	}
	// November: the whole month, capped at the monthly prices; first seen in it.
	if a := got[1]; a.Hours != 720 || a.Estimated || !near(a.AmountNet, 5.49+0.5+0.2) {
		t.Errorf("november: %+v", a)
	}
	// December: 24 hours so far.
	if a := got[2]; a.Hours != 24 || !near(a.AmountNet, 24*0.0088+24*0.0008+0.2) {
		t.Errorf("december: %+v", a)
	}
	if Accruals(nil, firstSeen, now) != nil || Accruals(&connector.Cost{}, firstSeen, now) != nil {
		t.Error("no cost must give no accruals")
	}
	// Without a start the first sighting counts; nothing is estimated.
	got = Accruals(&connector.Cost{MonthlyNet: 7.3}, firstSeen, now)
	if len(got) != 2 || got[0].Estimated || !near(got[1].AmountNet, 24*0.01) {
		t.Errorf("no since: %+v", got)
	}
	// Very old resources are bounded.
	got = Accruals(&connector.Cost{MonthlyNet: 1, Since: "1999-01-01T00:00:00Z"}, firstSeen, now)
	if len(got) != maxAccrualMonths {
		t.Errorf("%d months", len(got))
	}
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-4 }
