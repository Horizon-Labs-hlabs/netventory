package hetzner

import (
	"fmt"
	"strconv"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// Object Storage has no price in the API: list prices (EUR, net) as of
// December 2026, overridable per source. The base price covers 1 TB of
// storage for the whole account, not per bucket.
const (
	DefaultBucketBase  = 6.49
	DefaultBucketPerTB = 6.47 // € 0.0087 per TB-hour × 744 h
)

type bucketPrices struct{ Base, PerTBMonth float64 }

// hoursPerMonth turns a monthly price into an hourly one where the API only
// has monthly prices (volumes, snapshots, floating IPs).
const hoursPerMonth = 730

func newCost(currency, since string) *connector.Cost {
	if currency == "" {
		currency = "EUR"
	}
	return &connector.Cost{Currency: currency, Since: since}
}

func (p *pricing) primaryIPPrice(typ, loc string) (locationPrice, bool) {
	for _, x := range p.PrimaryIPs {
		if x.Type == typ {
			return priceAt(x.Prices, loc)
		}
	}
	return locationPrice{}, false
}

func (p *pricing) floatingIPPrice(typ, loc string) (locationPrice, bool) {
	for _, x := range p.FloatingIPs {
		if x.Type == typ {
			return priceAt(x.Prices, loc)
		}
	}
	return locationPrice{}, false
}

func item(kind, detail string, lp locationPrice) connector.CostItem {
	return connector.CostItem{Kind: kind, Detail: detail, MonthlyNet: lp.PriceMonthly.net(), HourlyNet: lp.PriceHourly.net()}
}

func monthlyItem(kind, detail string, monthly float64) connector.CostItem {
	return connector.CostItem{Kind: kind, Detail: detail, MonthlyNet: monthly, HourlyNet: monthly / hoursPerMonth}
}

// serverCost: the server type at its location, backups (a percentage of
// the server price), its primary IPs and floating IPs, and its snapshots.
func (s *snapshot) serverCost(sv server) *connector.Cost {
	c := newCost(s.pricing.Currency, sv.Created)
	if lp, ok := priceAt(sv.ServerType.Prices, sv.Location.Name); ok {
		c.AddItem(item("server", sv.ServerType.Name+" · "+sv.Location.Name, lp))
		if sv.BackupWindow != nil {
			pct, _ := strconv.ParseFloat(s.pricing.ServerBackup.Percentage, 64)
			if pct > 0 {
				f := pct / 100
				c.AddItem(connector.CostItem{Kind: "backup", Detail: s.pricing.ServerBackup.Percentage + " %",
					MonthlyNet: lp.PriceMonthly.net() * f, HourlyNet: lp.PriceHourly.net() * f})
			}
		}
	}
	for _, ip := range s.primaryIPs {
		if ip.AssigneeID != nil && *ip.AssigneeID == sv.ID && (ip.AssigneeType == "" || ip.AssigneeType == "server") {
			if lp, ok := s.pricing.primaryIPPrice(ip.Type, ip.Location.Name); ok && lp.PriceMonthly.net() > 0 {
				c.AddItem(item("primary_"+ip.Type, ip.IP, lp))
			}
		}
	}
	for _, ip := range s.floatingIPs {
		if ip.Server != nil && *ip.Server == sv.ID {
			if lp, ok := s.pricing.floatingIPPrice(ip.Type, ip.HomeLocation.Name); ok {
				c.AddItem(monthlyItem("floating_ip", ip.IP, lp.PriceMonthly.net()))
			}
		}
	}
	for _, im := range s.images {
		if im.CreatedFrom != nil && im.CreatedFrom.ID == sv.ID {
			c.AddItem(s.snapshotItem(im))
		}
	}
	return c
}

func (s *snapshot) snapshotItem(im image) connector.CostItem {
	return monthlyItem("snapshot", fmt.Sprintf("%.1f GB", im.ImageSize), im.ImageSize*s.pricing.Image.PricePerGBMonth.net())
}

func (s *snapshot) volumeCost(v volume) *connector.Cost {
	c := newCost(s.pricing.Currency, v.Created)
	c.AddItem(monthlyItem("volume", fmt.Sprintf("%.0f GB", v.Size), v.Size*s.pricing.Volume.PricePerGBMonth.net()))
	return c
}

func (s *snapshot) lbCost(lb loadBalancer) *connector.Cost {
	c := newCost(s.pricing.Currency, lb.Created)
	if lp, ok := priceAt(lb.LBType.Prices, lb.Location.Name); ok {
		c.AddItem(item("load_balancer", lb.LBType.Name+" · "+lb.Location.Name, lp))
	}
	return c
}

func (s *snapshot) primaryIPCost(ip primaryIP) *connector.Cost {
	c := newCost(s.pricing.Currency, ip.Created)
	if lp, ok := s.pricing.primaryIPPrice(ip.Type, ip.Location.Name); ok {
		c.AddItem(item("primary_"+ip.Type, ip.IP, lp))
	}
	return c
}

func (s *snapshot) floatingIPCost(ip floatingIP) *connector.Cost {
	c := newCost(s.pricing.Currency, ip.Created)
	if lp, ok := s.pricing.floatingIPPrice(ip.Type, ip.HomeLocation.Name); ok {
		c.AddItem(monthlyItem("floating_ip", ip.IP, lp.PriceMonthly.net()))
	}
	return c
}

func (s *snapshot) boxCost(b storageBox) *connector.Cost {
	c := newCost(s.pricing.Currency, b.Created)
	if lp, ok := priceAt(b.Type.Prices, b.Location.Name); ok {
		it := item("storage_box", b.Type.Name+" · "+b.Location.Name, lp)
		if it.HourlyNet == 0 {
			it.HourlyNet = it.MonthlyNet / hoursPerMonth
		}
		c.AddItem(it)
	}
	return c
}

const tb = 1e12

// bucketCosts splits the account-wide base price evenly over the buckets
// and the storage above the included 1 TB by each bucket's share of it.
func bucketCosts(buckets []bucket, p bucketPrices, currency string) []*connector.Cost {
	out := make([]*connector.Cost, len(buckets))
	var total float64
	for _, b := range buckets {
		total += float64(b.Size)
	}
	over := max(0, total-tb) / tb
	for i, b := range buckets {
		c := newCost(currency, b.Created)
		monthly := p.Base / float64(len(buckets))
		if total > 0 {
			monthly += over * p.PerTBMonth * float64(b.Size) / total
		}
		c.AddItem(monthlyItem("object_storage", formatBytes(b.Size), monthly))
		out[i] = c
	}
	return out
}

func formatBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB", "TB"} {
		if f < 1000 || u == "TB" {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return ""
}
