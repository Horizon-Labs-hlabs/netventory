// Package rancher reads clusters, nodes and business applications from
// Rancher (v2.7+) and, where the Trivy Operator runs, container
// vulnerabilities. It uses one read-only API token and the Kubernetes API
// proxy of Rancher (/k8s/clusters/<id>/…), so no kubeconfig is needed.
package rancher

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

func init() { connector.Register("rancher", New) }

// Namespaces that hold platform components, not business applications.
var defaultExcluded = []string{"kube-*", "cattle-*", "fleet-*", "rancher-*", "local", "calico-system", "tigera-operator",
	"cert-manager", "ingress-nginx", "longhorn-system", "cnpg-system", "trivy-system", "gatekeeper-system", "kyverno", "metallb-system", "monitoring"}

type Client struct {
	base     string
	auth     string
	http     *http.Client
	clusters []string // optional filter (ids or names)
	exclude  []string

	backupCheck  string        // stateful | all | off
	backupMaxAge time.Duration // last successful Velero backup must be newer

	once sync.Once
	snap []*clusterData
	err  error
}

func New(cfg connector.Config) (connector.Connector, error) {
	tok := strings.TrimSpace(cfg.Secret["token"])
	if tok == "" {
		return nil, errors.New("API token is required")
	}
	hc, err := connector.HTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(strings.TrimRight(cfg.BaseURL, "/"), "/v3")
	c := &Client{base: base, auth: "Bearer " + tok, http: hc, clusters: splitList(cfg.Options["clusters"]), exclude: defaultExcluded,
		backupCheck: strings.ToLower(strings.TrimSpace(cfg.Options["backup_check"])), backupMaxAge: parseHours(cfg.Options["backup_max_age_hours"], 26)}
	if v, ok := cfg.Options["exclude_namespaces"]; ok && strings.TrimSpace(v) != "" {
		c.exclude = splitList(v)
	}
	return c, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (c *Client) get(ctx context.Context, p string, q url.Values, out any) error {
	u := c.base + p
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	return connector.DoJSON(c.http, req, out)
}

type kubeList[T any] struct {
	Items    []T `json:"items"`
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

// list reads a Kubernetes collection through the Rancher proxy, page by page.
func list[T any](ctx context.Context, c *Client, cluster, p string, pageSize int) ([]T, error) {
	var all []T
	cont := ""
	for range 2000 {
		q := url.Values{"limit": {strconv.Itoa(pageSize)}}
		if cont != "" {
			q.Set("continue", cont)
		}
		var page kubeList[T]
		if err := c.get(ctx, "/k8s/clusters/"+url.PathEscape(cluster)+p, q, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.Metadata.Continue == "" {
			break
		}
		cont = page.Metadata.Continue
	}
	return all, nil
}

// ------------------------------------------------------------- API types

type cluster struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Provider string `json:"provider"`
	Driver   string `json:"driver"`
	Version  *struct {
		GitVersion string `json:"gitVersion"`
	} `json:"version"`
	NodeCount int `json:"nodeCount"`
}

type meta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

type node struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		ProviderID    string `json:"providerID"`
		Unschedulable bool   `json:"unschedulable"`
	} `json:"spec"`
	Status struct {
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
		NodeInfo struct {
			SystemUUID       string `json:"systemUUID"`
			OSImage          string `json:"osImage"`
			KernelVersion    string `json:"kernelVersion"`
			KubeletVersion   string `json:"kubeletVersion"`
			ContainerRuntime string `json:"containerRuntimeVersion"`
			Architecture     string `json:"architecture"`
		} `json:"nodeInfo"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
	} `json:"status"`
}

type workload struct {
	Kind     string
	Metadata meta `json:"metadata"`
	Spec     struct {
		Replicas *int `json:"replicas"`
		Template struct {
			Metadata meta `json:"metadata"`
			Spec     struct {
				Containers []struct {
					Name  string `json:"name"`
					Image string `json:"image"`
				} `json:"containers"`
			} `json:"spec"`
		} `json:"template"`
	} `json:"spec"`
	Status struct {
		ReadyReplicas          int `json:"readyReplicas"`
		NumberReady            int `json:"numberReady"`
		DesiredNumberScheduled int `json:"desiredNumberScheduled"`
	} `json:"status"`
}

func (w workload) desiredReady() (int, int) {
	if w.Kind == "DaemonSet" {
		return w.Status.DesiredNumberScheduled, w.Status.NumberReady
	}
	d := 1
	if w.Spec.Replicas != nil {
		d = *w.Spec.Replicas
	}
	return d, w.Status.ReadyReplicas
}

type ingress struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		TLS []struct {
			Hosts []string `json:"hosts"`
		} `json:"tls"`
		Rules []struct {
			Host string `json:"host"`
		} `json:"rules"`
	} `json:"spec"`
}

// ------------------------------------------------------------- snapshot

type app struct {
	ExtID     string
	Name      string
	Namespace string
	Key       string
	Workloads []workload
	Hosts     []string
	TLSHosts  map[string]bool
}

type clusterData struct {
	C         cluster
	Nodes     []node
	Apps      map[string]*app // ext id -> app
	byWL      map[string]string
	nsApps    map[string][]string
	Reachable bool
}

func clusterExt(id string) string     { return "cluster/" + id }
func nodeExt(cid, n string) string    { return "node/" + cid + "/" + n }
func appExt(cid, ns, k string) string { return "app/" + cid + "/" + ns + "/" + k }

func (c *Client) excluded(ns string) bool {
	for _, p := range c.exclude {
		if ok, _ := path.Match(p, ns); ok {
			return true
		}
	}
	return false
}

func appKey(w workload) string {
	for _, l := range []map[string]string{w.Metadata.Labels, w.Spec.Template.Metadata.Labels} {
		for _, k := range []string{"app.kubernetes.io/part-of", "app.kubernetes.io/name"} {
			if v := strings.TrimSpace(l[k]); v != "" {
				return v
			}
		}
	}
	return w.Metadata.Namespace
}

func (c *Client) clusterList(ctx context.Context) ([]cluster, error) {
	var res struct {
		Data []cluster `json:"data"`
	}
	if err := c.get(ctx, "/v3/clusters", nil, &res); err != nil {
		return nil, err
	}
	out := res.Data[:0]
	for _, cl := range res.Data {
		if len(c.clusters) == 0 || slices.Contains(c.clusters, cl.ID) || slices.Contains(c.clusters, cl.Name) {
			out = append(out, cl)
		}
	}
	return out, nil
}

// snapshot reads every selected cluster once per connector instance; the
// engine creates a fresh instance for each run.
func (c *Client) snapshot(ctx context.Context) ([]*clusterData, error) {
	c.once.Do(func() { c.snap, c.err = c.load(ctx) })
	return c.snap, c.err
}

func (c *Client) load(ctx context.Context) ([]*clusterData, error) {
	cls, err := c.clusterList(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*clusterData, 0, len(cls))
	for _, cl := range cls {
		cd := &clusterData{C: cl, Apps: map[string]*app{}, byWL: map[string]string{}, nsApps: map[string][]string{}}
		out = append(out, cd)
		if cl.State != "active" {
			continue
		}
		if err := c.loadCluster(ctx, cd); err != nil {
			return nil, fmt.Errorf("cluster %s: %w", cl.Name, err)
		}
		cd.Reachable = true
	}
	return out, nil
}

func (c *Client) loadCluster(ctx context.Context, cd *clusterData) error {
	cid := cd.C.ID
	var err error
	if cd.Nodes, err = list[node](ctx, c, cid, "/api/v1/nodes", 500); err != nil {
		return err
	}
	var wls []workload
	for _, k := range []struct{ kind, path string }{{"Deployment", "deployments"}, {"StatefulSet", "statefulsets"}, {"DaemonSet", "daemonsets"}} {
		items, err := list[workload](ctx, c, cid, "/apis/apps/v1/"+k.path, 500)
		if err != nil {
			return err
		}
		for i := range items {
			items[i].Kind = k.kind
		}
		wls = append(wls, items...)
	}
	for _, w := range wls {
		ns := w.Metadata.Namespace
		if c.excluded(ns) {
			continue
		}
		key := appKey(w)
		ext := appExt(cid, ns, key)
		a := cd.Apps[ext]
		if a == nil {
			a = &app{ExtID: ext, Name: key, Namespace: ns, Key: key, TLSHosts: map[string]bool{}}
			cd.Apps[ext] = a
			cd.nsApps[ns] = append(cd.nsApps[ns], ext)
		}
		a.Workloads = append(a.Workloads, w)
		cd.byWL[ns+"/"+w.Kind+"/"+w.Metadata.Name] = ext
	}
	ings, err := list[ingress](ctx, c, cid, "/apis/networking.k8s.io/v1/ingresses", 500)
	if err != nil && !connector.IsStatus(err, 403, 404) {
		return err
	}
	for _, in := range ings {
		ext := cd.appForIngress(in)
		if ext == "" {
			continue
		}
		a := cd.Apps[ext]
		for _, t := range in.Spec.TLS {
			for _, h := range t.Hosts {
				a.TLSHosts[h] = true
			}
		}
		for _, r := range in.Spec.Rules {
			if r.Host != "" && !slices.Contains(a.Hosts, r.Host) {
				a.Hosts = append(a.Hosts, r.Host)
			}
		}
	}
	return nil
}

func (cd *clusterData) appForIngress(in ingress) string {
	ns := in.Metadata.Namespace
	apps := cd.nsApps[ns]
	for _, k := range []string{"app.kubernetes.io/part-of", "app.kubernetes.io/name"} {
		if v := in.Metadata.Labels[k]; v != "" {
			if ext := appExt(cd.C.ID, ns, v); cd.Apps[ext] != nil {
				return ext
			}
		}
	}
	for _, ext := range apps {
		if strings.HasPrefix(in.Metadata.Name, cd.Apps[ext].Key) {
			return ext
		}
	}
	if len(apps) == 1 {
		return apps[0]
	}
	return ""
}

// appForResource maps a Trivy report's resource to an application; findings
// of platform workloads are attached to the cluster.
func (cd *clusterData) appForResource(ns, kind, name string) string {
	if ext := cd.byWL[ns+"/"+kind+"/"+name]; ext != "" {
		return ext
	}
	if kind == "ReplicaSet" { // <deployment>-<pod-template-hash>
		if i := strings.LastIndexByte(name, '-'); i > 0 {
			if ext := cd.byWL[ns+"/Deployment/"+name[:i]]; ext != "" {
				return ext
			}
		}
	}
	if apps := cd.nsApps[ns]; len(apps) == 1 {
		return apps[0]
	}
	return clusterExt(cd.C.ID)
}

// ------------------------------------------------------------- connector

func (c *Client) Test(ctx context.Context) (*connector.TestResult, error) {
	var v struct {
		Value string `json:"value"`
	}
	if err := c.get(ctx, "/v3/settings/server-version", nil, &v); err != nil {
		return nil, err
	}
	cls, err := c.clusterList(ctx)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	names := []string{}
	for _, cl := range cls {
		names = append(names, cl.Name)
		if cl.State != "active" {
			warnings = append(warnings, fmt.Sprintf("cluster %s is %s – skipped", cl.Name, cl.State))
			continue
		}
		if _, err := list[node](ctx, c, cl.ID, "/api/v1/nodes", 1); err != nil {
			warnings = append(warnings, fmt.Sprintf("cluster %s: Kubernetes API not readable (%v)", cl.Name, err))
			continue
		}
		var probe kubeList[map[string]any]
		if err := c.get(ctx, "/k8s/clusters/"+url.PathEscape(cl.ID)+"/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports", url.Values{"limit": {"1"}}, &probe); err != nil {
			warnings = append(warnings, fmt.Sprintf("cluster %s: no Trivy Operator reports readable – container vulnerabilities unavailable", cl.Name))
		}
		if c.backupCheck != "off" {
			if _, _, ok, msg := c.loadVelero(ctx, cl.ID); !ok {
				if msg == "" {
					msg = "Velero not installed"
				}
				warnings = append(warnings, fmt.Sprintf("cluster %s: %s – backup check unavailable", cl.Name, msg))
			}
		}
	}
	if len(cls) == 0 {
		warnings = append(warnings, "the token sees no cluster – make its user a member of the clusters, with a cluster role that may read nodes, workloads and ingresses")
	}
	return &connector.TestResult{Version: "Rancher " + v.Value, Message: fmt.Sprintf("%d cluster(s): %s", len(cls), strings.Join(names, ", ")), Warnings: warnings}, nil
}

func (c *Client) clusterURL(id string) string {
	return c.base + "/dashboard/c/" + url.PathEscape(id) + "/explorer"
}

func (c *Client) Inventory(ctx context.Context) ([]connector.Record, error) {
	snap, err := c.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var out []connector.Record
	for _, cd := range snap {
		cl := cd.C
		rec := connector.Record{ExternalID: clusterExt(cl.ID), Type: "cluster", Name: cl.Name, OS: "Kubernetes", URL: c.clusterURL(cl.ID),
			Attributes: map[string]string{"rancher_id": cl.ID, "provider": firstNonEmpty(cl.Provider, cl.Driver), "state": cl.State}}
		if cl.Version != nil {
			rec.OSVersion = cl.Version.GitVersion
		}
		for _, n := range cd.Nodes {
			rec.Relations = append(rec.Relations, connector.RelationRef{Type: "runs_on", TargetExternalID: nodeExt(cl.ID, n.Metadata.Name)})
		}
		out = append(out, rec)
		for _, n := range cd.Nodes {
			out = append(out, c.nodeRecord(cl, n))
		}
		for _, ext := range sortedKeys(cd.Apps) {
			out = append(out, c.appRecord(cl, cd.Apps[ext]))
		}
	}
	return out, nil
}

func (c *Client) nodeRecord(cl cluster, n node) connector.Record {
	ni := n.Status.NodeInfo
	r := connector.Record{ExternalID: nodeExt(cl.ID, n.Metadata.Name), Type: "server", Name: n.Metadata.Name, Hostname: n.Metadata.Name,
		BIOSUUID: ni.SystemUUID, OS: ni.OSImage,
		URL: c.clusterURL(cl.ID) + "/node/" + url.PathEscape(n.Metadata.Name),
		Attributes: map[string]string{"cluster": cl.Name, "kubelet": ni.KubeletVersion, "kernel": ni.KernelVersion,
			"container_runtime": ni.ContainerRuntime, "arch": ni.Architecture, "roles": strings.Join(nodeRoles(n), ",")}}
	if strings.HasPrefix(n.Spec.ProviderID, "vsphere://") {
		r.Type = "vm"
	}
	for _, a := range n.Status.Addresses {
		switch a.Type {
		case "InternalIP", "ExternalIP":
			if connector.UsefulIP(a.Address) {
				r.IPs = append(r.IPs, a.Address)
			}
		case "Hostname":
			if strings.Contains(a.Address, ".") {
				r.FQDN = a.Address
			}
		}
	}
	return r
}

func nodeRoles(n node) []string {
	var roles []string
	for k := range n.Metadata.Labels {
		if r, ok := strings.CutPrefix(k, "node-role.kubernetes.io/"); ok && r != "" {
			roles = append(roles, r)
		}
	}
	sort.Strings(roles)
	return roles
}

func (c *Client) appRecord(cl cluster, a *app) connector.Record {
	images, kinds := []string{}, []string{}
	desired, ready := 0, 0
	for _, w := range a.Workloads {
		d, r := w.desiredReady()
		desired += d
		ready += r
		kinds = append(kinds, strings.ToLower(w.Kind)+"/"+w.Metadata.Name)
		for _, ct := range w.Spec.Template.Spec.Containers {
			if !slices.Contains(images, ct.Image) {
				images = append(images, ct.Image)
			}
		}
	}
	sort.Strings(images)
	sort.Strings(kinds)
	sort.Strings(a.Hosts)
	r := connector.Record{ExternalID: a.ExtID, Type: "application", Name: a.Name, Environment: cl.Name,
		URL:       c.clusterURL(cl.ID) + "/namespace/" + url.PathEscape(a.Namespace),
		Relations: []connector.RelationRef{{Type: "runs_on", TargetExternalID: clusterExt(cl.ID)}},
		Attributes: map[string]string{"cluster": cl.Name, "namespace": a.Namespace, "workloads": truncate(strings.Join(kinds, ", "), 1000),
			"images": truncate(strings.Join(images, ", "), 1500), "replicas": fmt.Sprintf("%d/%d", ready, desired)}}
	if len(a.Hosts) > 0 {
		scheme := "http://"
		if a.TLSHosts[a.Hosts[0]] {
			scheme = "https://"
		}
		r.AppURL = scheme + a.Hosts[0]
		r.Attributes["hosts"] = strings.Join(a.Hosts, ", ")
	}
	return r
}

func (c *Client) Status(ctx context.Context) ([]connector.Status, error) {
	snap, err := c.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var out []connector.Status
	for _, cd := range snap {
		cl := cd.C
		st := connector.Status{ExternalID: clusterExt(cl.ID), State: "ok", Summary: cl.State, Details: map[string]any{"state": cl.State, "nodes": len(cd.Nodes), "applications": len(cd.Apps)}}
		switch cl.State {
		case "active":
		case "unavailable", "error":
			st.State = "crit"
		default:
			st.State = "warn"
		}
		var backups []veleroBackup
		var schedules []veleroSchedule
		velero, veleroErr := false, ""
		if cd.Reachable && c.backupCheck != "off" {
			backups, schedules, velero, veleroErr = c.loadVelero(ctx, cl.ID)
			st.Details["velero"] = velero
			if veleroErr != "" {
				st.Details["velero_error"] = veleroErr
			}
		}
		now := time.Now()
		out = append(out, st)
		for _, n := range cd.Nodes {
			s := connector.Status{ExternalID: nodeExt(cl.ID, n.Metadata.Name), State: "crit", Summary: "NotReady"}
			for _, cond := range n.Status.Conditions {
				if cond.Type == "Ready" && cond.Status == "True" {
					s.State, s.Summary = "ok", "Ready"
				}
			}
			if n.Spec.Unschedulable && s.State == "ok" {
				s.State, s.Summary = "warn", "Ready, cordoned"
			}
			out = append(out, s)
		}
		for _, ext := range sortedKeys(cd.Apps) {
			a := cd.Apps[ext]
			desired, ready, wl := 0, 0, []map[string]any{}
			for _, w := range a.Workloads {
				d, r := w.desiredReady()
				desired += d
				ready += r
				wl = append(wl, map[string]any{"kind": w.Kind, "name": w.Metadata.Name, "desired": d, "ready": r})
			}
			s := connector.Status{ExternalID: ext, Summary: fmt.Sprintf("%d/%d ready", ready, desired), Details: map[string]any{"workloads": wl}}
			switch {
			case desired == 0:
				s.State, s.Summary = "off", "scaled to 0"
			case ready >= desired:
				s.State = "ok"
			case ready == 0:
				s.State = "crit"
			default:
				s.State = "warn"
			}
			if velero {
				bi := evalBackup(a.Namespace, appLabels(a), backups, schedules, c.requiresBackup(a), now, c.backupMaxAge)
				s.Details["backup"] = bi
				if bi.Alert || bi.State == "ok" {
					s.Summary += " · " + bi.summary(now)
				}
				if s.State != "off" {
					s.State = worse(s.State, backupState(bi))
				}
			}
			out = append(out, s)
		}
	}
	return out, nil
}

// ------------------------------------------------------------- Trivy

type vulnReport struct {
	Metadata meta `json:"metadata"`
	Report   struct {
		Registry struct {
			Server string `json:"server"`
		} `json:"registry"`
		Artifact struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		} `json:"artifact"`
		Vulnerabilities []struct {
			ID        string   `json:"vulnerabilityID"`
			Resource  string   `json:"resource"`
			Installed string   `json:"installedVersion"`
			Fixed     string   `json:"fixedVersion"`
			Severity  string   `json:"severity"`
			Score     *float32 `json:"score"`
			Title     string   `json:"title"`
		} `json:"vulnerabilities"`
	} `json:"report"`
}

func (c *Client) Vulnerabilities(ctx context.Context) ([]connector.Vuln, error) {
	snap, err := c.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var out []connector.Vuln
	found := false
	for _, cd := range snap {
		if !cd.Reachable {
			continue
		}
		reps, err := list[vulnReport](ctx, c, cd.C.ID, "/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports", 50)
		if connector.IsStatus(err, 403, 404) {
			continue // Trivy Operator not installed in this cluster
		}
		if err != nil {
			return nil, fmt.Errorf("cluster %s: %w", cd.C.Name, err)
		}
		found = true
		for _, r := range reps {
			l := r.Metadata.Labels
			ns := firstNonEmpty(l["trivy-operator.resource.namespace"], r.Metadata.Namespace)
			if l["trivy-operator.resource.kind"] == "" {
				continue
			}
			ext := cd.appForResource(ns, l["trivy-operator.resource.kind"], l["trivy-operator.resource.name"])
			img := r.Report.Artifact.Repository
			if r.Report.Registry.Server != "" {
				img = r.Report.Registry.Server + "/" + img
			}
			if r.Report.Artifact.Tag != "" {
				img += ":" + r.Report.Artifact.Tag
			}
			for _, v := range r.Report.Vulnerabilities {
				x := connector.Vuln{ExternalID: ext, CVE: v.ID, Severity: v.Severity, Package: v.Resource, Version: v.Installed,
					FixedVersion: v.Fixed, Title: v.Title, Target: img}
				if v.Score != nil {
					x.CVSS = *v.Score
				}
				out = append(out, x)
			}
		}
	}
	if !found {
		return nil, connector.ErrNotConfigured
	}
	return out, nil
}

// ------------------------------------------------------------- helpers

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}
