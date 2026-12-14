package agentid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	maxProofBytes    = 16 << 10
	maxResponseBytes = 64 << 10
	maxHeaders       = 32
)

var regionHost = regexp.MustCompile(`^sts(-fips)?\.[a-z]{2}(-[a-z]+)+-[0-9]+\.amazonaws\.com$`)

type hostAllowFunc func(host string) bool

// stsHost allows only the global or a regional STS endpoint, with no port.
func stsHost(host string) bool { return host == "sts.amazonaws.com" || regionHost.MatchString(host) }

const audienceHeader = "X-Ibroker-Audience"

type aws struct {
	audience string
	client   *http.Client
	allow    hostAllowFunc
}

// NewAWS verifies a presigned sts:GetCallerIdentity request: raw is base64 of JSON
// {"url", "method", "headers"}. The broker only ever calls STS endpoints.
//
// The proof must carry a signed X-Ibroker-Audience header equal to audience, so a proof
// meant for another service cannot be replayed here.
func NewAWS(audience string, client *http.Client) Verifier {
	return newAWS(audience, client, stsHost)
}

func newAWS(audience string, client *http.Client, allow hostAllowFunc) Verifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return aws{audience: audience, client: &c, allow: allow}
}

type proof struct {
	URL     string            `json:"url"`
	Method  string            `json:"method"`
	Headers map[string]string `json:"headers"`
}

func (a aws) Verify(ctx context.Context, raw string) (Principal, error) {
	if len(raw) > maxProofBytes {
		return Principal{}, invalid("aws proof too large")
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return Principal{}, invalid("aws proof is not base64")
	}
	var pr proof
	if err := json.Unmarshal(b, &pr); err != nil {
		return Principal{}, invalid("aws proof is not json")
	}
	req, err := a.request(ctx, pr)
	if err != nil {
		return Principal{}, err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return Principal{}, invalid("sts call failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Principal{}, invalid("sts answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil || len(body) > maxResponseBytes {
		return Principal{}, invalid("sts response unreadable")
	}
	var out struct {
		XMLName xml.Name `xml:"https://sts.amazonaws.com/doc/2011-06-15/ GetCallerIdentityResponse"`
		Results []struct {
			Arns []string `xml:"Arn"`
		} `xml:"GetCallerIdentityResult"`
	}
	if err := xml.Unmarshal(body, &out); err != nil {
		return Principal{}, invalid("sts response is not a GetCallerIdentityResponse")
	}
	if len(out.Results) != 1 || len(out.Results[0].Arns) != 1 {
		return Principal{}, invalid("sts response must hold one result")
	}
	role, err := roleARN(strings.TrimSpace(out.Results[0].Arns[0]))
	if err != nil {
		return Principal{}, err
	}
	return Principal{AWSRoleARN: role}, nil
}

func (a aws) request(ctx context.Context, pr proof) (*http.Request, error) {
	u, err := url.Parse(pr.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !a.allow(u.Host) {
		return nil, invalid("aws proof url is not an sts endpoint")
	}
	if u.Query().Get("Action") != "GetCallerIdentity" {
		return nil, invalid("aws proof is not GetCallerIdentity")
	}
	headers, err := canonicalHeaders(pr.Headers)
	if err != nil {
		return nil, err
	}
	if err := a.checkAudience(u, headers); err != nil {
		return nil, err
	}
	method := pr.Method
	if method == "" {
		method = http.MethodPost
	}
	if method != http.MethodPost && method != http.MethodGet {
		return nil, invalid("aws proof method not allowed")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, invalid("aws proof url is malformed")
	}
	for k, v := range headers {
		if k == "Host" {
			continue
		}
		req.Header.Set(k, v)
	}
	return req, nil
}

// roleARN turns an assumed-role session ARN into the role's IAM ARN.
func roleARN(arn string) (string, error) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "sts" || parts[4] == "" {
		return "", invalid("caller arn is not an sts arn")
	}
	res := strings.Split(parts[5], "/")
	if len(res) != 3 || res[0] != "assumed-role" || res[1] == "" || res[2] == "" {
		return "", invalid("caller is not an assumed role")
	}
	return "arn:" + parts[1] + ":iam::" + parts[4] + ":role/" + res[1], nil
}

// canonicalHeaders folds header names once, so the check and the forwarded request see the same map.
func canonicalHeaders(in map[string]string) (map[string]string, error) {
	if len(in) > maxHeaders {
		return nil, invalid("aws proof has too many headers")
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		ck := http.CanonicalHeaderKey(k)
		if _, dup := out[ck]; dup {
			return nil, invalid("aws proof repeats a header")
		}
		out[ck] = v
	}
	return out, nil
}

func (a aws) checkAudience(u *url.URL, headers map[string]string) error {
	if value, found := headers[audienceHeader]; !found || a.audience == "" || value != a.audience {
		return invalid("aws proof audience mismatch")
	}
	var signed string
	sources := 0
	if q := u.Query()["X-Amz-SignedHeaders"]; len(q) > 0 {
		if len(q) > 1 {
			return invalid("aws proof repeats X-Amz-SignedHeaders")
		}
		signed, sources = q[0], sources+1
	}
	if auth, ok := headers["Authorization"]; ok && strings.Contains(auth, "SignedHeaders=") {
		parts := strings.Split(auth, "SignedHeaders=")
		if len(parts) > 2 {
			return invalid("aws proof repeats SignedHeaders")
		}
		signed, _, _ = strings.Cut(parts[1], ",")
		sources++
	}
	if sources != 1 {
		return invalid("aws proof must sign headers exactly once")
	}
	for _, h := range strings.Split(signed, ";") {
		if strings.EqualFold(strings.TrimSpace(h), audienceHeader) {
			return nil
		}
	}
	return invalid("aws proof audience header is not signed")
}
