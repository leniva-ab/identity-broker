package agentid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

const stsResp = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<GetCallerIdentityResult><Arn>%s</Arn><UserId>AROA:session</UserId><Account>123456789012</Account></GetCallerIdentityResult>
<ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>`

func presigned(t *testing.T, rawURL, method string, headers map[string]string) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"url": rawURL, "method": method, "headers": headers})
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func stsServer(t *testing.T, arn string, hits *atomic.Int32) (*httptest.Server, *http.Client, hostAllowFunc) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("Action") != "GetCallerIdentity" {
			http.Error(w, "bad action", http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" {
			http.Error(w, "headers not forwarded", http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(strings.Replace(stsResp, "%s", arn, 1)))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return srv, srv.Client(), func(h string) bool { return h == u.Host }
}

func TestAWS(t *testing.T) {
	var hits atomic.Int32
	srv, client, allow := stsServer(t, "arn:aws:sts::123456789012:assumed-role/agent/session", &hits)
	v := newAWS(brokerURL, client, allow)
	ctx := context.Background()
	good := srv.URL + "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-SignedHeaders=host%3Bx-ibroker-audience&X-Amz-Signature=abc"
	hdr := map[string]string{"X-Amz-Date": "20261214T000000Z", "X-Ibroker-Audience": brokerURL}

	for _, m := range []string{"POST", "GET"} {
		p, err := v.Verify(ctx, presigned(t, good, m, hdr))
		if err != nil || p.AWSRoleARN != "arn:aws:iam::123456789012:role/agent" || p.GCPServiceAccount != "" {
			t.Fatalf("%s: %+v %v", m, p, err)
		}
		if !p.Matches(policy.AgentIdentity{AWSRoleARN: "arn:aws:iam::123456789012:role/agent"}) {
			t.Fatal("registered role should match")
		}
	}

	before := hits.Load()
	bad := map[string]string{
		"not base64":        "%%%",
		"not json":          base64.StdEncoding.EncodeToString([]byte("nope")),
		"wrong action":      presigned(t, srv.URL+"/?Action=AssumeRole", "POST", hdr),
		"missing action":    presigned(t, srv.URL+"/", "POST", hdr),
		"http scheme":       presigned(t, strings.Replace(srv.URL, "https://", "http://", 1)+"/?Action=GetCallerIdentity", "POST", hdr),
		"bad method":        presigned(t, good, "DELETE", hdr),
		"userinfo":          presigned(t, strings.Replace(srv.URL, "https://", "https://u:p@", 1)+"/?Action=GetCallerIdentity", "POST", hdr),
		"no audience":       presigned(t, good, "POST", map[string]string{"X-Amz-Date": "x"}),
		"wrong audience":    presigned(t, good, "POST", map[string]string{"X-Amz-Date": "x", "X-Ibroker-Audience": "https://evil.example"}),
		"audience unsigned": presigned(t, srv.URL+"/?Action=GetCallerIdentity&X-Amz-SignedHeaders=host", "POST", hdr),
		"s3 bucket host":    presigned(t, "https://sts.s3-us-west-2.amazonaws.com/?Action=GetCallerIdentity", "POST", hdr),
		"non-sts host":      presigned(t, "https://evil.example.com/?Action=GetCallerIdentity", "POST", hdr),
		"suffix host":       presigned(t, "https://sts.amazonaws.com.evil.example/?Action=GetCallerIdentity", "POST", hdr),
		"prefix host":       presigned(t, "https://evilsts.amazonaws.com/?Action=GetCallerIdentity", "POST", hdr),
		"sub of region":     presigned(t, "https://x.sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity", "POST", hdr),
	}
	for name, tok := range bad {
		if _, err := v.Verify(ctx, tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if hits.Load() != before {
		t.Fatalf("rejected input still reached the server: %d extra calls", hits.Load()-before)
	}
}

func TestAWSDefaultHostAllowlist(t *testing.T) {
	for host, want := range map[string]bool{
		"sts.amazonaws.com":                true,
		"sts.eu-north-1.amazonaws.com":     true,
		"sts.us-gov-west-1.amazonaws.com":  true,
		"sts.s3-us-west-2.amazonaws.com":   false,
		"sts.s3-external-1.amazonaws.com":  false,
		"sts-fips.us-east-1.amazonaws.com": true,
		"sts.amazonaws.com:443":            false,
		"sts..amazonaws.com":               false,
		"sts.-.amazonaws.com":              false,
		"sts.amazonaws.com.evil.com":       false,
		"STS.amazonaws.com":                false,
		"amazonaws.com":                    false,
		"":                                 false,
	} {
		if got := stsHost(host); got != want {
			t.Errorf("%q: got %v want %v", host, got, want)
		}
	}
}

func TestAWSRejectsNonRoleAndRedirect(t *testing.T) {
	signedQ := "/?Action=GetCallerIdentity&X-Amz-SignedHeaders=host%3Bx-ibroker-audience"
	hdr := map[string]string{"X-Amz-Date": "x", "X-Ibroker-Audience": brokerURL}

	var hits atomic.Int32
	srv, client, allow := stsServer(t, "arn:aws:iam::123456789012:user/bob", &hits)
	v := newAWS(brokerURL, client, allow)
	if _, err := v.Verify(context.Background(), presigned(t, srv.URL+signedQ, "POST", hdr)); err == nil {
		t.Fatal("iam user accepted as role")
	}
	if hits.Load() != 1 {
		t.Fatalf("iam-user case did not reach the ARN check: %d hits", hits.Load())
	}

	var first, followed atomic.Int32
	redir := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/followed" {
			followed.Add(1)
			return
		}
		first.Add(1)
		http.Redirect(w, r, "/followed", http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	ru, _ := url.Parse(redir.URL)
	v = newAWS(brokerURL, redir.Client(), func(h string) bool { return h == ru.Host })
	if _, err := v.Verify(context.Background(), presigned(t, redir.URL+signedQ, "POST", hdr)); err == nil {
		t.Fatal("redirect accepted")
	}
	if first.Load() != 1 || followed.Load() != 0 {
		t.Fatalf("first=%d followed=%d", first.Load(), followed.Load())
	}
}

func TestAWSAmbiguousProofs(t *testing.T) {
	var hits atomic.Int32
	srv, client, allow := stsServer(t, "arn:aws:sts::123456789012:assumed-role/agent/s", &hits)
	v := newAWS(brokerURL, client, allow)
	base := srv.URL + "/?Action=GetCallerIdentity"
	sq := "&X-Amz-SignedHeaders=x-ibroker-audience"
	auth := "AWS4-HMAC-SHA256 Credential=x, SignedHeaders=x-ibroker-audience, Signature=y"
	h := func(extra map[string]string) map[string]string {
		m := map[string]string{"X-Amz-Date": "x", "X-Ibroker-Audience": brokerURL}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	cases := map[string]string{
		"case-variant audience": presigned(t, base+sq, "POST", h(map[string]string{"x-ibroker-audience": "https://evil.example"})),
		"case-variant date":     presigned(t, base+sq, "POST", h(map[string]string{"x-amz-date": "y"})),
		"both signing sources":  presigned(t, base+sq, "POST", h(map[string]string{"Authorization": auth})),
		"two query values":      presigned(t, base+sq+sq, "POST", h(nil)),
		"two SignedHeaders=":    presigned(t, base, "POST", h(map[string]string{"Authorization": auth + ", SignedHeaders=host"})),
		"no signing source":     presigned(t, base, "POST", h(nil)),
	}
	for name, tok := range cases {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("ambiguous proof reached the server: %d", hits.Load())
	}
	// lower-case header names from the agent are fine when unique
	if _, err := v.Verify(context.Background(), presigned(t, base+sq, "POST", map[string]string{"x-amz-date": "x", "x-ibroker-audience": brokerURL})); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeARN(t *testing.T) {
	for in, want := range map[string]string{
		"arn:aws:sts::123456789012:assumed-role/agent/s":    "arn:aws:iam::123456789012:role/agent",
		"arn:aws-us-gov:sts::123456789012:assumed-role/a/s": "arn:aws-us-gov:iam::123456789012:role/a",
	} {
		if got, err := roleARN(in); err != nil || got != want {
			t.Errorf("%s: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "arn:aws:iam::123456789012:role/agent", "arn:aws:sts::123456789012:assumed-role/agent", "arn:aws:sts::123456789012:federated-user/x", "garbage"} {
		if _, err := roleARN(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestAWSAuthorizationHeaderSignedHeaders(t *testing.T) {
	var hits atomic.Int32
	srv, client, allow := stsServer(t, "arn:aws:sts::123456789012:assumed-role/agent/s", &hits)
	v := newAWS(brokerURL, client, allow)
	u := srv.URL + "/?Action=GetCallerIdentity"
	h := func(auth string) map[string]string {
		return map[string]string{"X-Amz-Date": "x", "X-Ibroker-Audience": brokerURL, "Authorization": auth}
	}
	ok := "AWS4-HMAC-SHA256 Credential=x, SignedHeaders=host;x-amz-date;x-ibroker-audience, Signature=y"
	if _, err := v.Verify(context.Background(), presigned(t, u, "POST", h(ok))); err != nil {
		t.Fatal(err)
	}
	no := "AWS4-HMAC-SHA256 Credential=x, SignedHeaders=host;x-amz-date, Signature=y"
	if _, err := v.Verify(context.Background(), presigned(t, u, "POST", h(no))); err == nil {
		t.Fatal("unsigned audience accepted")
	}
}

func TestAWSResponseShape(t *testing.T) {
	for name, body := range map[string]string{
		"wrong root": `<Other xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/a/s</Arn></GetCallerIdentityResult></Other>`,
		"wrong ns":   `<GetCallerIdentityResponse xmlns="https://evil.example/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/a/s</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
		"two arns":   `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/a/s</Arn><Arn>arn:aws:sts::123456789012:assumed-role/b/s</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
		"duplicate":  `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/a/s</Arn></GetCallerIdentityResult><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/b/s</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`,
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		u, _ := url.Parse(srv.URL)
		v := newAWS(brokerURL, srv.Client(), func(h string) bool { return h == u.Host })
		tok := presigned(t, srv.URL+"/?Action=GetCallerIdentity&X-Amz-SignedHeaders=x-ibroker-audience", "POST", map[string]string{"X-Ibroker-Audience": brokerURL})
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("%s accepted", name)
		}
		srv.Close()
	}
}
