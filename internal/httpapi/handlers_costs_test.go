package httpapi

import "testing"

func TestCostItemCharges(t *testing.T) {
	end := "2027-03-31"
	cases := []struct {
		name string
		it   costItem
		year int
		want [12]float64
	}{
		{"monthly from June", costItem{Amount: 10, Interval: "month", StartDate: "2026-06-15"}, 2026, [12]float64{5: 10, 6: 10, 7: 10, 8: 10, 9: 10, 10: 10, 11: 10}},
		{"monthly ends in March", costItem{Amount: 10, Interval: "month", StartDate: "2026-06-15", EndDate: &end}, 2027, [12]float64{0: 10, 1: 10, 2: 10}},
		{"quarterly from February", costItem{Amount: 30, Interval: "quarter", StartDate: "2025-02-01"}, 2026, [12]float64{1: 30, 4: 30, 7: 30, 10: 30}},
		{"yearly in its month", costItem{Amount: 120, Interval: "year", StartDate: "2024-09-10"}, 2026, [12]float64{8: 120}},
		{"once", costItem{Amount: 999, Interval: "once", StartDate: "2026-04-01"}, 2026, [12]float64{3: 999}},
		{"once, other year", costItem{Amount: 999, Interval: "once", StartDate: "2025-04-01"}, 2026, [12]float64{}},
		{"not started", costItem{Amount: 5, Interval: "month", StartDate: "2028-01-01"}, 2026, [12]float64{}},
	}
	for _, c := range cases {
		if got := c.it.charges(c.year); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	q := costItem{Amount: 30, Interval: "quarter"}
	if q.monthly() != 10 {
		t.Errorf("quarterly monthly: %v", q.monthly())
	}
}

func TestCostItemValidate(t *testing.T) {
	ok := costItemInput{Name: " Lizenz ", Category: "software", Amount: 12, Interval: "year", StartDate: "2026-01-01",
		Assets: []costItemAsset{{AssetID: "0193e7a8-0000-7000-8000-000000000001"}}}
	if err := ok.validate(); err != nil || ok.Name != "Lizenz" || ok.Kind != "fixed" || ok.Assets[0].Share != 100 {
		t.Fatalf("valid item: %v %+v", err, ok)
	}
	bad := []costItemInput{
		{Name: "", Category: "software", Amount: 1, Interval: "month", StartDate: "2026-01-01"},
		{Name: "x", Category: "food", Amount: 1, Interval: "month", StartDate: "2026-01-01"},
		{Name: "x", Category: "cloud", Amount: -1, Interval: "month", StartDate: "2026-01-01"},
		{Name: "x", Category: "cloud", Amount: 1, Interval: "weekly", StartDate: "2026-01-01"},
		{Name: "x", Category: "cloud", Amount: 1, Interval: "month", StartDate: "01.01.2026"},
		{Name: "x", Category: "cloud", Amount: 1, Interval: "month", StartDate: "2026-02-01", EndDate: strPtr("2026-01-01")},
		{Name: "x", Category: "cloud", Amount: 1, Interval: "month", StartDate: "2026-01-01", Assets: []costItemAsset{{AssetID: "nope"}}},
		{Name: "x", Category: "cloud", Amount: 1, Interval: "month", StartDate: "2026-01-01", Assets: []costItemAsset{{AssetID: "0193e7a8-0000-7000-8000-000000000001", Share: 150}}},
	}
	for i, b := range bad {
		if err := b.validate(); err == nil {
			t.Errorf("%d accepted: %+v", i, b)
		}
	}
}

func strPtr(s string) *string { return &s }
