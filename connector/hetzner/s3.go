package hetzner

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// DefaultS3Endpoint is Hetzner Object Storage; {location} is fsn1, nbg1, hel1 ….
const DefaultS3Endpoint = "https://{location}.your-objectstorage.com"

// s3Client is a minimal, read-only S3 client (AWS Signature V4, path-style
// requests): list buckets, list objects, read ACL and policy.
type s3Client struct {
	endpoint string
	access   string
	secret   string
	http     *http.Client
	now      func() time.Time
}

type bucket struct {
	Name         string
	Location     string
	Created      string
	Size         int64
	Objects      int64
	Truncated    bool
	Public       bool
	PublicReason string
	CheckError   string
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// s3Escape is the URI encoding of SigV4: everything but unreserved
// characters, "/" kept when path is true.
func s3Escape(s string, path bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && path:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// sign adds AWS Signature V4 headers to a request without body. Besides
// host and the x-amz-* headers, the headers named in extra are signed.
func sign(req *http.Request, access, secret, region string, now time.Time, extra ...string) {
	amzDate := now.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", emptySHA256)

	names := append([]string{"host", "x-amz-content-sha256", "x-amz-date"}, extra...)
	for i := range names {
		names[i] = strings.ToLower(names[i])
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		v := req.Header.Get(n)
		if n == "host" {
			v = req.URL.Host
		}
		canonHeaders.WriteString(n + ":" + strings.TrimSpace(v) + "\n")
	}
	signed := strings.Join(names, ";")

	q := req.URL.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qs []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			qs = append(qs, s3Escape(k, false)+"="+s3Escape(v, false))
		}
	}
	path := req.URL.Path
	if path == "" {
		path = "/"
	}
	canonical := strings.Join([]string{req.Method, s3Escape(path, true), strings.Join(qs, "&"), canonHeaders.String(), signed, emptySHA256}, "\n")
	sum := sha256.Sum256([]byte(canonical))
	scope := day + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	key := hmacSHA256([]byte("AWS4"+secret), day)
	key = hmacSHA256(key, region)
	key = hmacSHA256(key, "s3")
	key = hmacSHA256(key, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(key, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+access+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

type s3Error struct {
	Status int
	Code   string
}

func (e *s3Error) Error() string { return fmt.Sprintf("HTTP %d %s", e.Status, e.Code) }

// get performs a signed GET of path (bucket and key, already unescaped) with
// the raw query q. Body is returned for 2xx answers.
func (s *s3Client) get(ctx context.Context, loc, path string, q url.Values) ([]byte, error) {
	base := strings.ReplaceAll(s.endpoint, "{location}", loc)
	u, err := url.Parse(strings.TrimRight(base, "/") + "/")
	if err != nil {
		return nil, err
	}
	u.Path = "/" + strings.TrimLeft(path, "/")
	u.RawPath = s3Escape(u.Path, true)
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	sign(req, s.access, s.secret, loc, now)
	resp, err := s.http.Do(req) //nolint:gosec // G704: endpoint is configured by an admin; that is the purpose of a connector
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return nil, fmt.Errorf("%s %s: %w", ue.Op, u.Host, ue.Err)
		}
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Code string `xml:"Code"`
		}
		_ = xml.Unmarshal(body, &e)
		return nil, &s3Error{Status: resp.StatusCode, Code: e.Code}
	}
	return body, nil
}

func (s *s3Client) listBuckets(ctx context.Context, loc string) ([]bucket, error) {
	body, err := s.get(ctx, loc, "/", nil)
	if err != nil {
		return nil, err
	}
	var res struct {
		Buckets []struct {
			Name         string `xml:"Name"`
			CreationDate string `xml:"CreationDate"`
		} `xml:"Buckets>Bucket"`
	}
	if err := xml.Unmarshal(body, &res); err != nil {
		return nil, err
	}
	out := make([]bucket, 0, len(res.Buckets))
	for _, b := range res.Buckets {
		out = append(out, bucket{Name: b.Name, Location: loc, Created: b.CreationDate})
	}
	return out, nil
}

// bucketLocation asks where a bucket lives; "" when the answer is empty.
func (s *s3Client) bucketLocation(ctx context.Context, loc, name string) string {
	body, err := s.get(ctx, loc, "/"+name, url.Values{"location": {""}})
	if err != nil {
		return ""
	}
	var res struct {
		Value string `xml:",chardata"`
	}
	_ = xml.Unmarshal(body, &res)
	return strings.TrimSpace(res.Value)
}

// buckets lists every bucket once, at the location it lives in. A listing
// may also show buckets of other locations, so each one is asked.
func (c *Client) buckets(ctx context.Context) ([]bucket, []string) {
	var out []bucket
	var errs []string
	seen := map[string]bool{}
	for _, loc := range c.s3Locs {
		list, err := c.s3.listBuckets(ctx, loc)
		if err != nil {
			errs = append(errs, loc+": "+err.Error())
			continue
		}
		for _, b := range list {
			if seen[b.Name] {
				continue
			}
			if l := c.s3.bucketLocation(ctx, loc, b.Name); l != "" && l != loc {
				if !containsStr(c.s3Locs, l) {
					continue // the listing of that location is not wanted
				}
				b.Location = l
			}
			seen[b.Name] = true
			out = append(out, b)
		}
	}
	return out, errs
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// readBuckets lists the buckets and adds up their objects (at most maxObj
// per bucket; the size is then marked partial).
func (c *Client) readBuckets(ctx context.Context) ([]bucket, []string) {
	list, errs := c.buckets(ctx)
	connector.Parallel(ctx, indexes(len(list)), 4, func(ctx context.Context, i int) {
		b := &list[i]
		size, n, trunc, err := c.s3.bucketUsage(ctx, b.Location, b.Name, c.maxObj)
		if err != nil {
			b.CheckError = err.Error()
			return
		}
		b.Size, b.Objects, b.Truncated = size, n, trunc
	})
	return list, errs
}

func indexes(n int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = i
	}
	return out
}

func (s *s3Client) bucketUsage(ctx context.Context, loc, name string, maxObj int) (size, count int64, truncated bool, err error) {
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "max-keys": {"1000"}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		body, err := s.get(ctx, loc, "/"+name, q)
		if err != nil {
			return 0, 0, false, err
		}
		var res struct {
			Contents []struct {
				Size int64 `xml:"Size"`
			} `xml:"Contents"`
			IsTruncated bool   `xml:"IsTruncated"`
			Next        string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(body, &res); err != nil {
			return 0, 0, false, err
		}
		for _, o := range res.Contents {
			size += o.Size
		}
		count += int64(len(res.Contents))
		if !res.IsTruncated || res.Next == "" {
			return size, count, false, nil
		}
		if count >= int64(maxObj) {
			return size, count, true, nil
		}
		token = res.Next
	}
}

// bucketExposure lists the buckets and checks whether anyone can read them
// (an ACL grant to all users or a policy allowing principal "*").
func (c *Client) bucketExposure(ctx context.Context) []bucket {
	list, _ := c.buckets(ctx)
	connector.Parallel(ctx, indexes(len(list)), 4, func(ctx context.Context, i int) {
		b := &list[i]
		b.Public, b.PublicReason, b.CheckError = c.s3.publicAccess(ctx, b.Location, b.Name)
	})
	return list
}

func (s *s3Client) publicAccess(ctx context.Context, loc, name string) (bool, string, string) {
	body, err := s.get(ctx, loc, "/"+name, url.Values{"acl": {""}})
	if err != nil {
		return false, "", err.Error()
	}
	var acl struct {
		Grants []struct {
			URI        string `xml:"Grantee>URI"`
			Permission string `xml:"Permission"`
		} `xml:"AccessControlList>Grant"`
	}
	if err := xml.Unmarshal(body, &acl); err != nil {
		return false, "", err.Error()
	}
	for _, g := range acl.Grants {
		if strings.HasSuffix(g.URI, "/AllUsers") || strings.HasSuffix(g.URI, "/AuthenticatedUsers") {
			return true, "ACL grants " + g.Permission + " to " + g.URI[strings.LastIndex(g.URI, "/")+1:], ""
		}
	}
	body, err = s.get(ctx, loc, "/"+name, url.Values{"policy": {""}})
	var se *s3Error
	if errors.As(err, &se) && (se.Status == http.StatusNotFound || se.Status == http.StatusNotImplemented) {
		return false, "", ""
	}
	if err != nil {
		return false, "", err.Error()
	}
	if reason := publicPolicy(body); reason != "" {
		return true, reason, ""
	}
	return false, "", ""
}

// publicPolicy returns the actions a bucket policy allows to everyone.
func publicPolicy(doc []byte) string {
	var p struct {
		Statement []struct {
			Effect    string          `json:"Effect"`
			Principal json.RawMessage `json:"Principal"`
			Action    json.RawMessage `json:"Action"`
			Condition json.RawMessage `json:"Condition"`
		} `json:"Statement"`
	}
	if json.Unmarshal(doc, &p) != nil {
		return ""
	}
	var actions []string
	for _, st := range p.Statement {
		if st.Effect != "Allow" || len(st.Condition) > 0 && string(st.Condition) != "null" && string(st.Condition) != "{}" {
			continue
		}
		if !anyone(st.Principal) {
			continue
		}
		actions = append(actions, strings.Trim(string(st.Action), `[]"`))
	}
	if len(actions) == 0 {
		return ""
	}
	return "policy allows " + strings.ReplaceAll(strings.Join(actions, ", "), `"`, "") + " to everyone"
}

func anyone(principal json.RawMessage) bool {
	var s string
	if json.Unmarshal(principal, &s) == nil {
		return s == "*"
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(principal, &m) == nil {
		for _, v := range m {
			var one string
			if json.Unmarshal(v, &one) == nil && one == "*" {
				return true
			}
			var many []string
			if json.Unmarshal(v, &many) == nil {
				for _, x := range many {
					if x == "*" {
						return true
					}
				}
			}
		}
	}
	return false
}
