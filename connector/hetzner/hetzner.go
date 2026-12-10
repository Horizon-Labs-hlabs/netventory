// Package hetzner reads servers, volumes, load balancers, networks,
// firewalls, IPs, certificates, snapshots, DNS zones and Storage Boxes from
// the Hetzner Cloud API, and buckets from Hetzner Object Storage (S3), with
// list prices per resource. Use a read-only API token: the connector only
// sends GET requests.
package hetzner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("hetzner", New) }

// DefaultBaseURL is the Hetzner Cloud API.
const DefaultBaseURL = "https://api.hetzner.cloud/v1"

// Resource groups that can be switched off with the "resources" option.
// Servers are always read.
var allResources = []string{"volumes", "load_balancers", "networks", "firewalls", "ips", "certificates", "snapshots", "storage_boxes", "buckets", "dns"}

type Client struct {
	base     string // …/v1 of the Cloud API
	boxBase  string // …/v1 of the Hetzner API (Storage Boxes)
	token    string
	http     *http.Client
	include  map[string]bool
	s3       *s3Client // nil without S3 credentials
	s3Locs   []string
	s3Prices bucketPrices
	maxObj   int
}

func New(cfg connector.Config) (connector.Connector, error) {
	token := strings.TrimSpace(cfg.Secret["token"])
	if token == "" {
		return nil, errors.New("API token is required")
	}
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if !strings.HasSuffix(base, "/v1") {
		base += "/v1"
	}
	c := &Client{base: base, boxBase: base, token: token, http: hc, include: map[string]bool{}}
	// Storage Boxes live in the Hetzner API next to the Cloud API; a custom
	// base URL (proxy, tests) serves both.
	if u, err := url.Parse(base); err == nil && u.Host == "api.hetzner.cloud" {
		c.boxBase = "https://api.hetzner.com/v1"
	}
	sel := splitList(cfg.Options["resources"])
	for _, r := range allResources {
		c.include[r] = len(sel) == 0 || slices.Contains(sel, r)
	}
	if ak, sk := strings.TrimSpace(cfg.Secret["s3_access_key"]), strings.TrimSpace(cfg.Secret["s3_secret_key"]); ak != "" && sk != "" && c.include["buckets"] {
		ep := strings.TrimSpace(cfg.Options["s3_endpoint"])
		if ep == "" {
			ep = DefaultS3Endpoint
		}
		if !strings.Contains(ep, "{location}") {
			return nil, errors.New("s3_endpoint must contain {location}")
		}
		if _, err := connector.ParseBaseURL(strings.ReplaceAll(ep, "{location}", "fsn1")); err != nil {
			return nil, fmt.Errorf("s3_endpoint: %w", err)
		}
		c.s3 = &s3Client{endpoint: ep, access: ak, secret: sk, http: hc}
		c.s3Locs = splitList(cfg.Options["s3_locations"])
		if len(c.s3Locs) == 0 {
			c.s3Locs = []string{"fsn1", "nbg1", "hel1"}
		}
	}
	c.s3Prices = bucketPrices{Base: DefaultBucketBase, PerTBMonth: DefaultBucketPerTB}
	if v, err := strconv.ParseFloat(strings.TrimSpace(cfg.Options["s3_price_base"]), 64); err == nil && v >= 0 {
		c.s3Prices.Base = v
	}
	if v, err := strconv.ParseFloat(strings.TrimSpace(cfg.Options["s3_price_tb"]), 64); err == nil && v >= 0 {
		c.s3Prices.PerTBMonth = v
	}
	c.maxObj = 1_000_000
	if v, err := strconv.Atoi(strings.TrimSpace(cfg.Options["bucket_max_objects"])); err == nil && v > 0 {
		c.maxObj = v
	}
	return c, nil
}

func splitList(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == ',' || r == ' ' || r == ';' || r == '\n' })
}

func (c *Client) get(ctx context.Context, base, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	return connector.DoJSON(c.http, req, out)
}

// list reads every page of a collection: the items are under key.
func list[T any](ctx context.Context, c *Client, base, path, key string) ([]T, error) {
	var out []T
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	for page := 1; page > 0 && page <= 1000; {
		var env map[string]json.RawMessage
		if err := c.get(ctx, base, fmt.Sprintf("%s%spage=%d&per_page=50", path, sep, page), &env); err != nil {
			return nil, err
		}
		var items []T
		if raw, ok := env[key]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
		}
		out = append(out, items...)
		var meta struct {
			Pagination struct {
				NextPage *int `json:"next_page"`
			} `json:"pagination"`
		}
		page = 0
		if raw, ok := env["meta"]; ok && json.Unmarshal(raw, &meta) == nil && meta.Pagination.NextPage != nil {
			page = *meta.Pagination.NextPage
		}
	}
	return out, nil
}

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	res := &connector.TestResult{Version: "Hetzner Cloud API", Warnings: []string{}}
	servers, err := list[server](ctx, c, c.base, "/servers", "servers")
	if err != nil {
		if connector.IsStatus(err, http.StatusUnauthorized) {
			return nil, errors.New("hetzner rejected the API token")
		}
		return nil, err
	}
	var pr pricingEnv
	if err := c.get(ctx, c.base, "/pricing", &pr); err != nil {
		res.Warnings = append(res.Warnings, "prices not readable: "+err.Error())
	}
	res.Message = fmt.Sprintf("%d server(s) in the project", len(servers))
	if c.include["storage_boxes"] {
		if _, err := list[storageBox](ctx, c, c.boxBase, "/storage_boxes", "storage_boxes"); err != nil {
			res.Warnings = append(res.Warnings, "Storage Boxes not readable: "+err.Error())
		}
	}
	if c.s3 != nil {
		n := 0
		for _, loc := range c.s3Locs {
			b, err := c.s3.listBuckets(ctx, loc)
			if err != nil {
				res.Warnings = append(res.Warnings, "Object Storage "+loc+": "+err.Error())
				continue
			}
			n += len(b)
		}
		res.Message += fmt.Sprintf(", %d bucket(s)", n)
	}
	return res, nil
}

// money is a Hetzner price ({"net":"1.2300","gross":"1.4637"}).
type money struct {
	Net string `json:"net"`
}

func (m money) net() float64 {
	v, _ := strconv.ParseFloat(m.Net, 64)
	return v
}

type locationPrice struct {
	Location     string `json:"location"`
	PriceHourly  money  `json:"price_hourly"`
	PriceMonthly money  `json:"price_monthly"`
}

func priceAt(prices []locationPrice, loc string) (locationPrice, bool) {
	for _, p := range prices {
		if p.Location == loc {
			return p, true
		}
	}
	return locationPrice{}, false
}

type pricingEnv struct {
	Pricing pricing `json:"pricing"`
}

type pricing struct {
	Currency   string `json:"currency"`
	PrimaryIPs []struct {
		Type   string          `json:"type"`
		Prices []locationPrice `json:"prices"`
	} `json:"primary_ips"`
	FloatingIPs []struct {
		Type   string          `json:"type"`
		Prices []locationPrice `json:"prices"`
	} `json:"floating_ips"`
	Image struct {
		PricePerGBMonth money `json:"price_per_gb_month"`
	} `json:"image"`
	Volume struct {
		PricePerGBMonth money `json:"price_per_gb_month"`
	} `json:"volume"`
	ServerBackup struct {
		Percentage string `json:"percentage"`
	} `json:"server_backup"`
}

type location struct {
	Name        string `json:"name"`
	City        string `json:"city"`
	Country     string `json:"country"`
	NetworkZone string `json:"network_zone"`
}

type deprecation *struct {
	Announced        string `json:"announced"`
	UnavailableAfter string `json:"unavailable_after"`
}

type server struct {
	ID         int64             `json:"id"`
	Name       string            `json:"name"`
	Status     string            `json:"status"`
	Created    string            `json:"created"`
	Labels     map[string]string `json:"labels"`
	Location   location          `json:"location"`
	ServerType struct {
		Name         string          `json:"name"`
		Description  string          `json:"description"`
		Cores        int             `json:"cores"`
		Memory       float64         `json:"memory"`
		Disk         int             `json:"disk"`
		CPUType      string          `json:"cpu_type"`
		Architecture string          `json:"architecture"`
		Deprecation  deprecation     `json:"deprecation"`
		Prices       []locationPrice `json:"prices"`
		Locations    []struct {
			Name        string      `json:"name"`
			Deprecation deprecation `json:"deprecation"`
		} `json:"locations"`
	} `json:"server_type"`
	Image *struct {
		ID          int64       `json:"id"`
		Type        string      `json:"type"`
		Name        string      `json:"name"`
		Description string      `json:"description"`
		OSFlavor    string      `json:"os_flavor"`
		OSVersion   string      `json:"os_version"`
		Deprecation deprecation `json:"deprecation"`
	} `json:"image"`
	PrimaryDiskSize int  `json:"primary_disk_size"`
	RescueEnabled   bool `json:"rescue_enabled"`
	Locked          bool `json:"locked"`
	Protection      struct {
		Delete  bool `json:"delete"`
		Rebuild bool `json:"rebuild"`
	} `json:"protection"`
	BackupWindow   *string `json:"backup_window"`
	PlacementGroup *struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"placement_group"`
	PublicNet struct {
		IPv4 *struct {
			ID      int64  `json:"id"`
			IP      string `json:"ip"`
			Blocked bool   `json:"blocked"`
		} `json:"ipv4"`
		IPv6 *struct {
			ID      int64  `json:"id"`
			IP      string `json:"ip"`
			Blocked bool   `json:"blocked"`
		} `json:"ipv6"`
		FloatingIPs []int64 `json:"floating_ips"`
		Firewalls   []struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
		} `json:"firewalls"`
	} `json:"public_net"`
	PrivateNet []struct {
		Network  int64    `json:"network"`
		IP       string   `json:"ip"`
		AliasIPs []string `json:"alias_ips"`
		MAC      string   `json:"mac_address"`
	} `json:"private_net"`
	Volumes         []int64 `json:"volumes"`
	LoadBalancers   []int64 `json:"load_balancers"`
	IncludedTraffic int64   `json:"included_traffic"`
	OutgoingTraffic *int64  `json:"outgoing_traffic"`
	IngoingTraffic  *int64  `json:"ingoing_traffic"`
}

type volume struct {
	ID       int64             `json:"id"`
	Name     string            `json:"name"`
	Size     float64           `json:"size"` // GB
	Server   *int64            `json:"server"`
	Assignee json.RawMessage   `json:"assignee"`
	Location location          `json:"location"`
	Linux    string            `json:"linux_device"`
	Format   *string           `json:"format"`
	Status   string            `json:"status"`
	Created  string            `json:"created"`
	Labels   map[string]string `json:"labels"`
}

// serverID returns the server the volume is attached to (0 = none). The
// newer "assignee" field wins over the deprecated "server".
func (v volume) serverID() int64 {
	var a struct {
		Type string `json:"type"`
		ID   int64  `json:"id"`
	}
	if len(v.Assignee) > 0 && json.Unmarshal(v.Assignee, &a) == nil && a.ID != 0 && (a.Type == "" || a.Type == "server") {
		return a.ID
	}
	if v.Server != nil {
		return *v.Server
	}
	return 0
}

type primaryIP struct {
	ID           int64             `json:"id"`
	Name         string            `json:"name"`
	IP           string            `json:"ip"`
	Type         string            `json:"type"` // ipv4 | ipv6
	AssigneeID   *int64            `json:"assignee_id"`
	AssigneeType string            `json:"assignee_type"`
	Location     location          `json:"location"`
	Blocked      bool              `json:"blocked"`
	Created      string            `json:"created"`
	Labels       map[string]string `json:"labels"`
}

type floatingIP struct {
	ID           int64             `json:"id"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	IP           string            `json:"ip"`
	Type         string            `json:"type"`
	Server       *int64            `json:"server"`
	HomeLocation location          `json:"home_location"`
	Blocked      bool              `json:"blocked"`
	Created      string            `json:"created"`
	Labels       map[string]string `json:"labels"`
}

type firewallRule struct {
	Direction   string   `json:"direction"`
	Protocol    string   `json:"protocol"`
	Port        *string  `json:"port"`
	SourceIPs   []string `json:"source_ips"`
	Description *string  `json:"description"`
}

type firewall struct {
	ID        int64             `json:"id"`
	Name      string            `json:"name"`
	Created   string            `json:"created"`
	Labels    map[string]string `json:"labels"`
	Rules     []firewallRule    `json:"rules"`
	AppliedTo []struct {
		Type          string              `json:"type"`
		Server        *struct{ ID int64 } `json:"server"`
		LabelSelector *struct {
			Selector string `json:"selector"`
		} `json:"label_selector"`
		AppliedToResources []struct {
			Type   string              `json:"type"`
			Server *struct{ ID int64 } `json:"server"`
		} `json:"applied_to_resources"`
	} `json:"applied_to"`
}

type network struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	IPRange string `json:"ip_range"`
	Created string `json:"created"`
	Subnets []struct {
		Type        string `json:"type"`
		IPRange     string `json:"ip_range"`
		NetworkZone string `json:"network_zone"`
		Gateway     string `json:"gateway"`
	} `json:"subnets"`
	Routes []struct {
		Destination string `json:"destination"`
		Gateway     string `json:"gateway"`
	} `json:"routes"`
	Servers []int64           `json:"servers"`
	Labels  map[string]string `json:"labels"`
}

type lbTarget struct {
	Type   string              `json:"type"`
	Server *struct{ ID int64 } `json:"server"`
	IP     *struct {
		IP string `json:"ip"`
	} `json:"ip"`
	LabelSelector *struct {
		Selector string `json:"selector"`
	} `json:"label_selector"`
	HealthStatus []struct {
		ListenPort int    `json:"listen_port"`
		Status     string `json:"status"`
	} `json:"health_status"`
	Targets []lbTarget `json:"targets"`
}

type loadBalancer struct {
	ID        int64             `json:"id"`
	Name      string            `json:"name"`
	Created   string            `json:"created"`
	Labels    map[string]string `json:"labels"`
	Location  location          `json:"location"`
	Algorithm struct {
		Type string `json:"type"`
	} `json:"algorithm"`
	LBType struct {
		Name   string          `json:"name"`
		Prices []locationPrice `json:"prices"`
	} `json:"load_balancer_type"`
	PublicNet struct {
		Enabled bool `json:"enabled"`
		IPv4    struct {
			IP string `json:"ip"`
		} `json:"ipv4"`
		IPv6 struct {
			IP string `json:"ip"`
		} `json:"ipv6"`
	} `json:"public_net"`
	PrivateNet []struct {
		Network int64  `json:"network"`
		IP      string `json:"ip"`
	} `json:"private_net"`
	Services []struct {
		Protocol        string `json:"protocol"`
		ListenPort      int    `json:"listen_port"`
		DestinationPort int    `json:"destination_port"`
	} `json:"services"`
	Targets []lbTarget `json:"targets"`
}

type certificate struct {
	ID             int64    `json:"id"`
	Name           string   `json:"name"`
	Type           string   `json:"type"`
	DomainNames    []string `json:"domain_names"`
	NotValidBefore string   `json:"not_valid_before"`
	NotValidAfter  string   `json:"not_valid_after"`
	Created        string   `json:"created"`
	Status         *struct {
		Issuance string `json:"issuance"`
		Renewal  string `json:"renewal"`
	} `json:"status"`
	UsedBy []struct {
		ID   int64  `json:"id"`
		Type string `json:"type"`
	} `json:"used_by"`
	Labels map[string]string `json:"labels"`
}

type image struct {
	ID          int64   `json:"id"`
	Type        string  `json:"type"` // snapshot | backup
	Description string  `json:"description"`
	ImageSize   float64 `json:"image_size"` // GB
	DiskSize    float64 `json:"disk_size"`
	Created     string  `json:"created"`
	BoundTo     *int64  `json:"bound_to"`
	CreatedFrom *struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	} `json:"created_from"`
	Labels map[string]string `json:"labels"`
}

type storageBox struct {
	ID       int64             `json:"id"`
	Name     string            `json:"name"`
	Username string            `json:"username"`
	Status   string            `json:"status"`
	Server   string            `json:"server"`
	Created  string            `json:"created"`
	Labels   map[string]string `json:"labels"`
	Location location          `json:"location"`
	Type     struct {
		Name   string          `json:"name"`
		Size   int64           `json:"size"`
		Prices []locationPrice `json:"prices"`
	} `json:"storage_box_type"`
	Stats struct {
		Size          int64 `json:"size"`
		SizeData      int64 `json:"size_data"`
		SizeSnapshots int64 `json:"size_snapshots"`
	} `json:"stats"`
	Access struct {
		ReachableExternally bool `json:"reachable_externally"`
		SSH                 bool `json:"ssh_enabled"`
		Samba               bool `json:"samba_enabled"`
		WebDAV              bool `json:"webdav_enabled"`
	} `json:"access_settings"`
	Protection struct {
		Delete bool `json:"delete"`
	} `json:"protection"`
}

type zone struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Mode string `json:"mode"`
}

type rrset struct {
	Name    string `json:"name"`
	Type    string `json:"type"`
	Records []struct {
		Value string `json:"value"`
	} `json:"records"`
}

// snapshot is everything one run reads. Optional parts that fail with
// 401/403/404 (e.g. a token of a project without Storage Boxes) stay empty.
type snapshot struct {
	pricing      pricing
	servers      []server
	volumes      []volume
	primaryIPs   []primaryIP
	floatingIPs  []floatingIP
	firewalls    []firewall
	networks     []network
	lbs          []loadBalancer
	certs        []certificate
	images       []image
	boxes        []storageBox
	buckets      []bucket
	bucketErrors []string
}

func optional(err error) error {
	if connector.IsStatus(err, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound) {
		return nil
	}
	return err
}

func (c *Client) snapshot(ctx context.Context, withBuckets bool) (*snapshot, error) {
	s := &snapshot{}
	var err error
	if s.servers, err = list[server](ctx, c, c.base, "/servers", "servers"); err != nil {
		return nil, err
	}
	var pr pricingEnv
	if err := c.get(ctx, c.base, "/pricing", &pr); optional(err) != nil {
		return nil, err
	}
	s.pricing = pr.Pricing
	steps := []struct {
		need bool
		fn   func() error
	}{
		{true, func() (e error) {
			s.primaryIPs, e = list[primaryIP](ctx, c, c.base, "/primary_ips", "primary_ips")
			return
		}},
		{true, func() (e error) {
			s.floatingIPs, e = list[floatingIP](ctx, c, c.base, "/floating_ips", "floating_ips")
			return
		}},
		{true, func() (e error) { s.firewalls, e = list[firewall](ctx, c, c.base, "/firewalls", "firewalls"); return }},
		{true, func() (e error) { s.volumes, e = list[volume](ctx, c, c.base, "/volumes", "volumes"); return }},
		{c.include["networks"], func() (e error) { s.networks, e = list[network](ctx, c, c.base, "/networks", "networks"); return }},
		{c.include["load_balancers"], func() (e error) {
			s.lbs, e = list[loadBalancer](ctx, c, c.base, "/load_balancers", "load_balancers")
			return
		}},
		{c.include["certificates"], func() (e error) {
			s.certs, e = list[certificate](ctx, c, c.base, "/certificates", "certificates")
			return
		}},
		{c.include["snapshots"], func() (e error) { s.images, e = list[image](ctx, c, c.base, "/images?type=snapshot", "images"); return }},
		{c.include["storage_boxes"], func() (e error) {
			s.boxes, e = list[storageBox](ctx, c, c.boxBase, "/storage_boxes", "storage_boxes")
			return
		}},
	}
	for _, st := range steps {
		if st.need {
			if err := optional(st.fn()); err != nil {
				return nil, err
			}
		}
	}
	if withBuckets && c.s3 != nil {
		s.buckets, s.bucketErrors = c.readBuckets(ctx)
	}
	return s, nil
}
