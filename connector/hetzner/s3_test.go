package hetzner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Horizon-Labs-hlabs/netventory/connector"
)

// The "GET Object" example of the AWS Signature V4 documentation.
func TestSignV4(t *testing.T) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	sign(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC), "range")
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, " +
		"Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// The "GET Bucket (List Objects)" example: query parameters are signed sorted.
func TestSignV4Query(t *testing.T) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
	sign(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7") {
		t.Errorf("got %s", got)
	}
}

func s3Server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("S3 client sent %s", r.Method)
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AK/") || !strings.Contains(auth, "/s3/aws4_request") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
			return
		}
		region := strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 Credential=AK/"), "/")[1]
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/":
			if region != "fsn1" {
				_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Buckets></Buckets></ListAllMyBucketsResult>`))
				return
			}
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListAllMyBucketsResult><Owner><ID>x</ID></Owner><Buckets>` +
				`<Bucket><Name>media</Name><CreationDate>2026-01-02T03:04:05.000Z</CreationDate></Bucket>` +
				`<Bucket><Name>logs</Name><CreationDate>2026-02-02T03:04:05.000Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>`))
		case q.Has("location"):
			_, _ = w.Write([]byte(`<LocationConstraint>fsn1</LocationConstraint>`))
		case q.Has("acl"):
			grant := ""
			if r.URL.Path == "/media" {
				grant = `<Grant><Grantee xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee><Permission>READ</Permission></Grant>`
			}
			_, _ = w.Write([]byte(`<AccessControlPolicy><AccessControlList>` + grant + `</AccessControlList></AccessControlPolicy>`))
		case q.Has("policy"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`<Error><Code>NoSuchBucketPolicy</Code></Error>`))
		case q.Get("list-type") == "2" && r.URL.Path == "/media":
			if q.Get("continuation-token") == "" {
				_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>a</Key><Size>600000000000</Size></Contents><Contents><Key>b</Key><Size>500000000000</Size></Contents>` +
					`<IsTruncated>true</IsTruncated><NextContinuationToken>t/2+x</NextContinuationToken></ListBucketResult>`))
				return
			}
			if q.Get("continuation-token") != "t/2+x" {
				t.Errorf("token %q", q.Get("continuation-token"))
			}
			_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>c</Key><Size>300000000000</Size></Contents><IsTruncated>false</IsTruncated></ListBucketResult>`))
		case q.Get("list-type") == "2":
			_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>l</Key><Size>100000000000</Size></Contents><IsTruncated>false</IsTruncated></ListBucketResult>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func newS3TestClient(t *testing.T, cloud, s3 string, opts map[string]string) *Client {
	t.Helper()
	o := map[string]string{"s3_endpoint": s3 + "/{location}"}
	for k, v := range opts {
		o[k] = v
	}
	c, err := New(connector.Config{BaseURL: cloud, VerifyTLS: true, Options: o,
		Secret: map[string]string{"token": testToken, "s3_access_key": "AK", "s3_secret_key": "SK"}})
	if err != nil {
		t.Fatal(err)
	}
	cl := c.(*Client)
	// The test server routes by path; strip the {location} path segment again.
	cl.s3.endpoint = s3
	return cl
}

func TestBuckets(t *testing.T) {
	cloud := fixtureServer(t, nil)
	s3 := s3Server(t)
	c := newS3TestClient(t, cloud.URL, s3.URL, nil)
	recs, err := c.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := byExt(recs, func(r connector.Record) string { return r.ExternalID })
	media, logs := m["bucket/fsn1/media"], m["bucket/fsn1/logs"]
	if media.Attributes["size_bytes"] != "1400000000000" || media.Attributes["objects"] != "3" || logs.Attributes["size_bytes"] != "100000000000" {
		t.Fatalf("buckets: %+v / %+v", media, logs)
	}
	// 1.5 TB in all: 0.5 TB above the included 1 TB, base price split in two.
	if !near(media.Cost.MonthlyNet, DefaultBucketBase/2+0.5*DefaultBucketPerTB*14/15) || !near(logs.Cost.MonthlyNet, DefaultBucketBase/2+0.5*DefaultBucketPerTB/15) {
		t.Errorf("costs: %v %v", media.Cost.MonthlyNet, logs.Cost.MonthlyNet)
	}
	sts, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ms := byExt(sts, func(s connector.Status) string { return s.ExternalID })
	if st := ms["bucket/fsn1/media"]; st.State != "crit" || !has(codes(st), FindBucketPublic) {
		t.Errorf("public bucket: %+v", st)
	}
	if st := ms["bucket/fsn1/logs"]; st.State != "ok" {
		t.Errorf("private bucket: %+v", st)
	}
}

func TestBucketLimit(t *testing.T) {
	cloud := fixtureServer(t, nil)
	s3 := s3Server(t)
	c := newS3TestClient(t, cloud.URL, s3.URL, map[string]string{"bucket_max_objects": "1", "s3_locations": "fsn1", "resources": "buckets"})
	recs, err := c.Inventory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m := byExt(recs, func(r connector.Record) string { return r.ExternalID })
	if m["bucket/fsn1/media"].Attributes["size_partial"] != "true" {
		t.Errorf("limit not applied: %+v", m["bucket/fsn1/media"])
	}
}

func TestS3EndpointValidation(t *testing.T) {
	for _, ep := range []string{"https://fsn1.your-objectstorage.com", "ftp://{location}.example.com"} {
		_, err := New(connector.Config{BaseURL: DefaultBaseURL, Options: map[string]string{"s3_endpoint": ep},
			Secret: map[string]string{"token": "x", "s3_access_key": "a", "s3_secret_key": "b"}})
		if err == nil {
			t.Errorf("%s accepted", ep)
		}
	}
}

func TestPublicPolicy(t *testing.T) {
	if r := publicPolicy([]byte(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":"x"}]}`)); r == "" {
		t.Error("public policy not detected")
	}
	if r := publicPolicy([]byte(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam:::user/p"]},"Action":"s3:*"}]}`)); r != "" {
		t.Errorf("private policy reported: %s", r)
	}
	if r := publicPolicy([]byte(`{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}`)); r != "" {
		t.Errorf("conditional policy reported: %s", r)
	}
}
