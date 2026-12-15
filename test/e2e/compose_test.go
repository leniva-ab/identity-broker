//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/policy"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
)

// The compose suite drives the real broker image over HTTP. `make e2e` starts the stack and
// exports these addresses; the issuer and GitHub URLs are the ones the broker reaches inside the
// compose network, because they end up in the signed tokens and the manifest conversions.
type stack struct {
	exchange, onboarding, agent, control string
	issuer                               string
	version                              string
	hc                                   *http.Client
}

func envOrFatal(t *testing.T, k string) string {
	t.Helper()
	v := os.Getenv(k)
	if v == "" {
		t.Fatalf("%s is not set; run through make e2e", k)
	}
	return v
}

func newStack(t *testing.T) *stack {
	t.Helper()
	return &stack{
		exchange: envOrFatal(t, "IBROKER_E2E_EXCHANGE_URL"), onboarding: envOrFatal(t, "IBROKER_E2E_ONBOARDING_URL"),
		agent:   envOrFatal(t, "IBROKER_E2E_AGENT_URL"),
		control: envOrFatal(t, "IBROKER_E2E_CONTROL_URL"), issuer: envOrFatal(t, "IBROKER_E2E_ISSUER"),
		version: envOrFatal(t, "IBROKER_E2E_VERSION"), hc: &http.Client{Timeout: 30 * time.Second},
	}
}

type reply struct {
	status  int
	raw     []byte
	reason  string
	auditID string
}

func (s *stack) do(t *testing.T, method, u string, hdr map[string]string, body []byte) reply {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, u, rd)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := reply{status: resp.StatusCode, raw: raw}
	var env struct{ Reason, AuditID string }
	var lower struct {
		Reason  string `json:"reason"`
		AuditID string `json:"audit_id"`
	}
	if json.Unmarshal(raw, &lower) == nil {
		env.Reason, env.AuditID = lower.Reason, lower.AuditID
	}
	r.reason, r.auditID = env.Reason, env.AuditID
	return r
}

func (s *stack) ctl(t *testing.T, path string, in any) []byte {
	t.Helper()
	var body []byte
	method := http.MethodGet
	if in != nil {
		method = http.MethodPost
		body, _ = json.Marshal(in)
	}
	r := s.do(t, method, s.control+path, map[string]string{"Content-Type": "application/json"}, body)
	if r.status != 200 {
		t.Fatalf("control %s: %d %s", path, r.status, r.raw)
	}
	return r.raw
}

// waitHealthy polls /healthz until it answers 200 (with the built version, for the brokers), or the deadline passes.
func (s *stack) waitHealthy(t *testing.T, base string, wantVersion bool) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	var last string
	for {
		resp, err := s.hc.Get(base + "/healthz")
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var h struct{ Version string }
			if resp.StatusCode == 200 && json.Unmarshal(raw, &h) == nil {
				if wantVersion && h.Version != s.version {
					t.Fatalf("%s reports version %q, want %q", base, h.Version, s.version)
				}
				return
			}
			last = fmt.Sprintf("%d %s", resp.StatusCode, raw)
		} else {
			last = err.Error()
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s/healthz not healthy before the deadline: %s", base, last)
		}
		select {
		case <-t.Context().Done():
			t.Fatal("test ended while waiting for health")
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (s *stack) tok(t *testing.T, base, over map[string]any) string {
	t.Helper()
	now := time.Now().Unix()
	c := map[string]any{
		"iss": s.issuer, "aud": audience, "jti": randHex(8), "iat": now, "nbf": now - 5, "exp": now + 300,
		"sha": headSHA, "run_id": "1", "run_attempt": "1", "actor": "octo", "actor_id": "42",
		"runner_environment": "github-hosted", "repository_owner_id": strconv.FormatInt(ownerID, 10),
	}
	for k, v := range base {
		c[k] = v
	}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	var out struct{ Token string }
	if err := json.Unmarshal(s.ctl(t, "/control/oidc/sign", map[string]any{"claims": c}), &out); err != nil || out.Token == "" {
		t.Fatalf("sign: %v", err)
	}
	return out.Token
}

// rebase points a URL the broker built from its public_url at the published onboarding port.
func (s *stack) rebase(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s.onboarding + u.RequestURI()
}

type appCreds struct {
	id     int64
	secret []byte
	pem    []byte
	slug   string
}

// onboard runs the real onboarding flow for role against the fake GitHub: start, page, then the
// redirect to the agent, which claims, converts, imports and reports. It returns the done page.
func (s *stack) onboard(t *testing.T, role string, a appCreds, bundle *policy.Bundle) string {
	t.Helper()
	m := bundle.Manifests[role]
	conv := core.Conversion{
		AppID: a.id, OwnerID: ownerID, OwnerLogin: "leniva-ab", Slug: a.slug, ClientID: "Iv1." + randHex(6),
		PEM: a.pem, WebhookSecret: a.secret, ClientSecret: []byte(randHex(20)),
		Permissions: m.DefaultPermissions, Events: m.DefaultEvents,
	}
	code := "code-" + randHex(8)
	s.ctl(t, "/control/github/conversions", map[string]any{"code": code, "conversion": conv})

	startTok := s.tok(t, map[string]any{
		"repository_id": strconv.FormatInt(policyRepo, 10), "repository": "leniva-ab/identity-broker-policy",
		"job_workflow_ref": wfOnboard, "ref_protected": "true", "environment": "onboarding", "ref": "refs/heads/main", "event_name": "workflow_dispatch",
	}, nil)
	body, _ := json.Marshal(map[string]any{"role": role})
	start := s.do(t, "POST", s.onboarding+"/v1/apps/onboarding", map[string]string{"Authorization": "Bearer " + startTok}, body)
	if start.status != 200 {
		t.Fatalf("onboarding start %s: %d %s", role, start.status, start.raw)
	}
	var u struct{ URL string }
	if err := json.Unmarshal(start.raw, &u); err != nil || u.URL == "" {
		t.Fatalf("start body: %s", start.raw)
	}
	state := u.URL[strings.LastIndex(u.URL, "/")+1:]
	page := s.do(t, "GET", s.rebase(t, u.URL), nil, nil)
	if page.status != 200 || !bytes.Contains(page.raw, []byte(`name="manifest"`)) {
		t.Fatalf("onboarding page: %d %s", page.status, page.raw)
	}
	cb := s.do(t, "GET", s.agent+"/callback?code="+code+"&state="+state, nil, nil)
	if cb.status != 200 || !bytes.Contains(cb.raw, []byte("Outcome: imported")) {
		t.Fatalf("agent callback %s: %d %s", role, cb.status, cb.raw)
	}
	return string(cb.raw)
}

func (s *stack) exchangeToken(t *testing.T, token, role string) reply {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"role": role})
	return s.do(t, "POST", s.exchange+"/v1/tokens", map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}, b)
}

func (s *stack) ghRequests(t *testing.T) []fakegh.Request {
	t.Helper()
	var out []fakegh.Request
	if err := json.Unmarshal(s.ctl(t, "/control/github/requests", nil), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func count(reqs []fakegh.Request, method, substr string) int {
	n := 0
	for _, r := range reqs {
		if r.Method == method && strings.Contains(r.Path, substr) {
			n++
		}
	}
	return n
}

// provisionAWS creates what the operator's infrastructure code owns on AWS: the state table,
// the log group and stream, and one empty external KMS key behind an alias per role slot.
func provisionAWS(t *testing.T, roles []string) {
	t.Helper()
	ep := envOrFatal(t, "IBROKER_E2E_AWS_ENDPOINT")
	if u, err := url.Parse(ep); err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		t.Fatalf("emulator endpoint %q is not loopback", ep)
	}
	for _, kv := range os.Environ() {
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "AWS_ENDPOINT_URL") && v != "" {
			t.Fatalf("%s must be unset", k)
		}
	}
	ctx := context.Background()
	cfg, err := awsx.NewConfig(ctx, "us-east-1", ep)
	if err != nil {
		t.Fatal(err)
	}
	ddb := dynamodb.NewFromConfig(cfg)
	table := "ibroker-e2e"
	if _, err := ddb.CreateTable(ctx, &dynamodb.CreateTableInput{
		TableName:            aws.String(table),
		AttributeDefinitions: []ddbtypes.AttributeDefinition{{AttributeName: aws.String("pk"), AttributeType: ddbtypes.ScalarAttributeTypeS}},
		KeySchema:            []ddbtypes.KeySchemaElement{{AttributeName: aws.String("pk"), KeyType: ddbtypes.KeyTypeHash}},
		BillingMode:          ddbtypes.BillingModePayPerRequest,
	}); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if err := dynamodb.NewTableExistsWaiter(ddb).Wait(ctx, &dynamodb.DescribeTableInput{TableName: &table}, time.Minute); err != nil {
		t.Fatal(err)
	}
	logs := cloudwatchlogs.NewFromConfig(cfg)
	if _, err := logs.CreateLogGroup(ctx, &cloudwatchlogs.CreateLogGroupInput{LogGroupName: aws.String("ibroker-e2e")}); err != nil {
		t.Fatalf("create log group: %v", err)
	}
	if _, err := logs.CreateLogStream(ctx, &cloudwatchlogs.CreateLogStreamInput{LogGroupName: aws.String("ibroker-e2e"), LogStreamName: aws.String("ibroker-audit")}); err != nil {
		t.Fatalf("create log stream: %v", err)
	}
	k := kms.NewFromConfig(cfg)
	for _, role := range roles {
		ref := config.KeyRef(ownerID, role)
		for _, slot := range []string{ref, ref + "-next"} {
			key, err := k.CreateKey(ctx, &kms.CreateKeyInput{Origin: kmstypes.OriginTypeExternal, KeySpec: kmstypes.KeySpecRsa2048, KeyUsage: kmstypes.KeyUsageTypeSignVerify})
			if err != nil {
				t.Fatalf("create key %s: %v", slot, err)
			}
			if _, err := k.CreateAlias(ctx, &kms.CreateAliasInput{AliasName: aws.String("alias/" + slot), TargetKeyId: key.KeyMetadata.KeyId}); err != nil {
				t.Fatalf("create alias %s: %v", slot, err)
			}
		}
	}
}

func runCompose(t *testing.T, cloud string) {
	s := newStack(t)
	bundle, err := policy.LoadDir(policyDir())
	if err != nil {
		t.Fatal(err)
	}
	roles := []string{"reader", "deps-approve", "deps-merge"}
	apps := map[string]appCreds{}
	_, keyPEM := sharedKey(t)
	pub := func() string {
		k, _ := sharedKey(t)
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	}()

	t.Run("healthz", func(t *testing.T) {
		s.waitHealthy(t, s.exchange, true)
		s.waitHealthy(t, s.onboarding, true)
		s.waitHealthy(t, s.agent, false)
		s.waitHealthy(t, s.control, false)
	})

	t.Run("provision", func(t *testing.T) {
		if cloud == "aws" {
			provisionAWS(t, roles)
		}
		// GCP: the onboarding broker creates the fake custody slots itself.
	})

	t.Run("seed", func(t *testing.T) {
		repos := []core.Repo{
			{ID: repoA, OwnerID: ownerID, Name: "service-a", FullName: "leniva-ab/service-a"},
			{ID: repoB, OwnerID: ownerID, Name: "service-b", FullName: "leniva-ab/service-b"},
			{ID: repoFor, OwnerID: otherOwner, Name: "secret-repo", FullName: "other-org/secret-repo"},
		}
		for i, role := range roles {
			id := int64(101 + i)
			apps[role] = appCreds{id: id, secret: []byte(randHex(24)), pem: keyPEM, slug: "leniva-ab-" + role}
			s.ctl(t, "/control/github/trust-key", map[string]any{"app_id": id, "public_key_pem": pub})
			s.ctl(t, "/control/github/installations", map[string]any{"app_id": id, "installation_id": 9000 + id, "owner_id": ownerID})
			for _, r := range repos {
				s.ctl(t, "/control/github/repos", map[string]any{"installation_id": 9000 + id, "repo": r})
			}
		}
	})

	t.Run("onboard", func(t *testing.T) {
		for _, role := range roles {
			done := s.onboard(t, role, apps[role], bundle)
			// No installer is registered, so the done page lists the manual install.
			if role == "deps-approve" {
				for _, want := range []string{"https://fakes:8442/apps/leniva-ab-deps-approve/installations/new", "service-a"} {
					if !strings.Contains(done, want) {
						t.Fatalf("done page of %s lacks %q: %s", role, want, done)
					}
				}
			}
		}
		// A second onboarding of a registered role is refused, which proves the registration
		// reached the shared store.
		tok := s.tok(t, map[string]any{
			"repository_id": strconv.FormatInt(policyRepo, 10), "job_workflow_ref": wfOnboard, "ref_protected": "true", "environment": "onboarding",
			"ref": "refs/heads/main", "event_name": "workflow_dispatch",
		}, nil)
		b, _ := json.Marshal(map[string]any{"role": "reader"})
		r := s.do(t, "POST", s.onboarding+"/v1/apps/onboarding", map[string]string{"Authorization": "Bearer " + tok}, b)
		if r.status != 409 || r.reason != "ALREADY_ONBOARDED" {
			t.Fatalf("second onboarding: %d %s", r.status, r.raw)
		}
	})

	t.Run("token-allow", func(t *testing.T) {
		before := count(s.ghRequests(t), "POST", "/access_tokens")
		r := s.exchangeToken(t, s.tok(t, readerClaims(), nil), "reader")
		if r.status != 200 {
			t.Fatalf("exchange: %d %s", r.status, r.raw)
		}
		var out struct {
			Token        string
			Repositories []string
			Permissions  map[string]string
			AuditID      string `json:"audit_id"`
		}
		_ = json.Unmarshal(r.raw, &out)
		if out.Token == "" || out.AuditID == "" || out.Permissions["contents"] != "read" {
			t.Fatalf("token reply: %s", r.raw)
		}
		reqs := s.ghRequests(t)
		if count(reqs, "POST", "/access_tokens") <= before {
			t.Fatal("the fake GitHub saw no installation token mint")
		}
		var sawMint bool
		for _, q := range reqs {
			if q.Method != "POST" || !strings.Contains(q.Path, "/access_tokens") {
				continue
			}
			if m, ok := q.Body.(map[string]any); ok && m["repository_ids"] != nil {
				perms, _ := m["permissions"].(map[string]any)
				sawMint = sawMint || perms["contents"] == "read"
			}
		}
		if !sawMint {
			t.Fatalf("no mint for repository ids with contents:read in %v", reqs)
		}
	})

	t.Run("token-deny", func(t *testing.T) {
		before := count(s.ghRequests(t), "POST", "/access_tokens")
		tok := s.tok(t, readerClaims(), map[string]any{"repository_owner_id": strconv.FormatInt(otherOwner, 10)})
		r := s.exchangeToken(t, tok, "reader")
		if r.status != 403 || r.reason != "OWNER_NOT_TRUSTED" || r.auditID == "" {
			t.Fatalf("want 403 OWNER_NOT_TRUSTED, got %d %s", r.status, r.raw)
		}
		if n := count(s.ghRequests(t), "POST", "/access_tokens"); n != before {
			t.Fatalf("a denied request minted %d token(s)", n-before)
		}
	})

	t.Run("webhook", func(t *testing.T) {
		pr := core.PullRequest{Number: 7, NodeID: "PR_node_7", HeadSHA: headSHA, State: "open", HeadRef: "dependabot/go_modules/x",
			BaseRef: "main", AuthorLogin: "dependabot[bot]", AuthorID: botID, AuthorType: "Bot"}
		s.ctl(t, "/control/github/prs", map[string]any{
			"repo": "leniva-ab/service-a", "pr": pr, "commit_author_ids": []int64{botID, botID},
			"files": []core.PRFile{{Filename: "go.mod", Status: "modified", Patch: goModBump}, {Filename: "go.sum", Status: "modified", Patch: goSumOK}},
		})
		body, _ := json.Marshal(prPayload("opened", headSHA))
		mac := hmac.New(sha256.New, apps["deps-approve"].secret)
		mac.Write(body)
		hdr := map[string]string{
			"X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "d-" + randHex(6), "Content-Type": "application/json",
			"X-GitHub-Hook-Installation-Target-ID": strconv.FormatInt(apps["deps-approve"].id, 10),
			"X-Hub-Signature-256":                  "sha256=" + hex.EncodeToString(mac.Sum(nil)),
		}
		if r := s.do(t, "POST", s.exchange+"/v1/webhooks/github", hdr, body); r.status != 200 {
			t.Fatalf("webhook: %d %s", r.status, r.raw)
		}
		reqs := s.ghRequests(t)
		if count(reqs, "POST", "/reviews") != 1 || count(reqs, "POST", "/graphql") != 1 {
			var seen []string
			for _, q := range reqs {
				seen = append(seen, q.Method+" "+q.Path)
			}
			t.Fatalf("want one approval and one auto-merge request, got %d and %d: %v", count(reqs, "POST", "/reviews"), count(reqs, "POST", "/graphql"), seen)
		}
		var sawPRMint bool
		for _, q := range reqs {
			if m, ok := q.Body.(map[string]any); ok && q.Method == "POST" && strings.Contains(q.Path, "/access_tokens") {
				perms, _ := m["permissions"].(map[string]any)
				sawPRMint = sawPRMint || perms["pull_requests"] == "write"
			}
		}
		if !sawPRMint {
			t.Fatal("the fake GitHub saw no pull_requests:write mint for the webhook")
		}
		var tokens struct{ Issued, Live int }
		_ = json.Unmarshal(s.ctl(t, "/control/github/tokens", nil), &tokens)
		if tokens.Live != 1 { // only the reader token handed to its caller is still live
			t.Fatalf("tokens issued %d live %d: broker-held tokens were not revoked", tokens.Issued, tokens.Live)
		}

		bad := map[string]string{}
		for k, v := range hdr {
			bad[k] = v
		}
		bad["X-Hub-Signature-256"] = "sha256=" + strings.Repeat("0", 64)
		bad["X-GitHub-Delivery"] = "d-" + randHex(6)
		if r := s.do(t, "POST", s.exchange+"/v1/webhooks/github", bad, body); r.status != 401 || r.reason != "WEBHOOK_SIGNATURE_INVALID" {
			t.Fatalf("bad signature: %d %s", r.status, r.raw)
		}
	})
}

func TestComposeAWS(t *testing.T) { runCompose(t, "aws") }

func TestComposeGCP(t *testing.T) { runCompose(t, "gcp") }
