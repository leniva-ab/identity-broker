package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

func writeConfig(t *testing.T, cloud, bundlePath, sha string) string {
	t.Helper()
	scheme := "http"
	if cloud != "local" {
		scheme = "https"
	}
	cfg := "cloud: " + cloud + "\nmode: exchange\naudience: https://broker.test\n" +
		"github_api: " + scheme + "://127.0.0.1:1\ngithub_web: " + scheme + "://127.0.0.1:1\n" +
		"oidc_issuer: " + scheme + "://127.0.0.1:1\njwks_url: " + scheme + "://127.0.0.1:1/jwks\n" +
		"owners:\n  - owner_id: 1\n    login: acme\n    kind: organization\n    policy_repository_id: 2\n" +
		"    bundle_path: " + bundlePath + "\n    bundle_sha256: " + sha + "\n" +
		"    onboarding:\n      workflow_ref: acme/policy/.github/workflows/o.yml@refs/heads/main\n      environment: onboarding\n"
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func buildBundle(t *testing.T) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	sha, err := policy.BuildArchive(validDir, &buf)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p, sha
}

func TestServeRequiresConfig(t *testing.T) {
	t.Setenv("IBROKER_CONFIG", "")
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "IBROKER_CONFIG") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestServeRejectsBadBundle(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	bp, _ := buildBundle(t)
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "local", bp, strings.Repeat("0", 64)))
	t.Setenv("PORT", "0")
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "bundle") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "local", filepath.Join(t.TempDir(), "missing"), strings.Repeat("0", 64)))
	if code, _, _ := exec("serve"); code != 1 {
		t.Fatalf("missing bundle: code=%d", code)
	}
}

func TestServeAWSNeedsAWSSection(t *testing.T) {
	bp, sha := buildBundle(t)
	t.Setenv("AWS_CA_BUNDLE", "")
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "aws", bp, sha))
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "aws.") || !strings.Contains(errs, "required") {
		t.Fatalf("aws: code=%d err=%q", code, errs)
	}
}

func TestServeAWSRefusesEndpointEnv(t *testing.T) {
	bp, sha := buildBundle(t)
	for _, env := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_DYNAMODB"} {
		for _, optIn := range []string{"", "1"} {
			t.Run(env+"/optin="+optIn, func(t *testing.T) {
				t.Setenv("IBROKER_CONFIG", writeConfig(t, "aws", bp, sha))
				t.Setenv(env, "https://127.0.0.1:1")
				t.Setenv("IBROKER_ALLOW_EMULATOR", optIn)
				code, _, errs := exec("serve")
				// The opt-in must not make an env-only endpoint acceptable: other services
				// would fall back to the default credential chain, i.e. real AWS.
				if code != 1 || !strings.Contains(errs, env) || !strings.Contains(errs, "refusing") {
					t.Fatalf("code=%d err=%q", code, errs)
				}
			})
		}
	}
}

func TestServeAWSOptInNeedsEndpoint(t *testing.T) {
	bp, sha := buildBundle(t)
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "aws", bp, sha))
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "needs aws.endpoint") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestServeAWSRefusesCABundle(t *testing.T) {
	bp, sha := buildBundle(t)
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "aws", bp, sha))
	t.Setenv("AWS_CA_BUNDLE", "ca.pem")
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "AWS_CA_BUNDLE") || !strings.Contains(errs, "refusing") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestServeAWSRefusesConfigEndpoint(t *testing.T) {
	bp, sha := buildBundle(t)
	cfg := writeConfig(t, "aws", bp, sha)
	base, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	extra := "\naws:\n  region: us-east-1\n  table: t\n  log_group: g\n  endpoint: https://127.0.0.1:1\n"
	if err := os.WriteFile(cfg, append(base, extra...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IBROKER_CONFIG", cfg)
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "aws.endpoint") || !strings.Contains(errs, "refusing") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestServeGCPNeedsGCPSection(t *testing.T) {
	bp, sha := buildBundle(t)
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "gcp", bp, sha))
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "gcp.project") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestBuildHandlerLocalServesHealthz(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	bp, sha := buildBundle(t)
	cfgPath := writeConfig(t, "local", bp, sha)
	h, err := buildHandler(context.Background(), cfgPath, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, ln, h) }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	_, _ = b.ReadFrom(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(b.String(), "sha256:"+sha) {
		t.Fatalf("%d %s", resp.StatusCode, b.String())
	}
	resp, err = http.Post("http://"+ln.Addr().String()+"/v1/tokens", "application/json", strings.NewReader(`{"role":"release"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("tokens without bearer: %d", resp.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no graceful shutdown")
	}
}

func TestBuildHandlerOnboardingModeWiresOnboarder(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	bp, sha := buildBundle(t)
	p := writeConfig(t, "local", bp, sha)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(raw), "mode: exchange\n", "mode: onboarding\npublic_url: http://127.0.0.1:1\n", 1)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := buildHandler(context.Background(), p, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(`{"role":"release"}`)))
		return w.Code
	}
	// Without a bearer token the wired onboarder answers 401; an unwired one would answer 503.
	if got := do("POST", "/v1/apps/onboarding"); got != 401 {
		t.Fatalf("onboarding start: %d", got)
	}
	if got := do("POST", "/v1/tokens"); got != 404 {
		t.Fatalf("tokens route in onboarding mode: %d", got)
	}
}

func TestBuildHandlerExchangeModeWiresWebhooks(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	bp, sha := buildBundle(t)
	h, err := buildHandler(context.Background(), writeConfig(t, "local", bp, sha), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/webhooks/github", strings.NewReader(`{}`)))
	// An unwired route answers 503; the router rejects an unsigned delivery with 401.
	if w.Code != 401 || !strings.Contains(w.Body.String(), "WEBHOOK_SIGNATURE_INVALID") {
		t.Fatalf("webhook route: %d %s", w.Code, w.Body.String())
	}
}

func TestServeGCPRefusesEmulatorHost(t *testing.T) {
	bp, sha := buildBundle(t)
	cfg := writeConfig(t, "gcp", bp, sha)
	t.Setenv("IBROKER_CONFIG", cfg)
	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:1")
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "FIRESTORE_EMULATOR_HOST") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	// With the explicit opt-in the guard passes and the next check (gcp section) speaks.
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	code, _, errs = exec("serve")
	if code != 1 || strings.Contains(errs, "refusing") || !strings.Contains(errs, "gcp.project") {
		t.Fatalf("with opt-in: code=%d err=%q", code, errs)
	}
}

func TestServeLocalCloudNeedsAllowLocal(t *testing.T) {
	bp, sha := buildBundle(t)
	t.Setenv("IBROKER_CONFIG", writeConfig(t, "local", bp, sha))
	t.Setenv("IBROKER_ALLOW_LOCAL", "")
	code, _, errs := exec("serve")
	if code != 1 || !strings.Contains(errs, "IBROKER_ALLOW_LOCAL=1") {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestBuildHandlerCombinedModeServesBothRouteSets(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	bp, sha := buildBundle(t)
	p := writeConfig(t, "local", bp, sha)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(raw), "mode: exchange\n", "mode: combined\npublic_url: http://127.0.0.1:1\n", 1)
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var errs bytes.Buffer
	h, err := buildHandler(context.Background(), p, &errs)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(errs.String(), "warning") {
		t.Fatalf("no startup warning: %q", errs.String())
	}
	for path, want := range map[string]int{"/v1/tokens": 401, "/v1/apps/onboarding": 401, "/v1/webhooks/github": 401} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(`{"role":"release"}`)))
		if w.Code != want {
			t.Errorf("%s: %d want %d", path, w.Code, want)
		}
	}
}

func TestServeLogsDenialsAsJSONWithAuditID(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	bp, sha := buildBundle(t)
	var errs bytes.Buffer
	h, err := buildHandler(context.Background(), writeConfig(t, "local", bp, sha), &errs)
	if err != nil {
		t.Fatal(err)
	}
	const secretToken = "not.a.jwt-but-secret-looking"
	r := httptest.NewRequest("POST", "/v1/tokens", strings.NewReader(`{"role":"release"}`))
	r.Header.Set("Authorization", "Bearer "+secretToken)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("status %d", w.Code)
	}
	var auditID string
	for _, line := range strings.Split(strings.TrimSpace(errs.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "request denied" {
			auditID, _ = m["audit_id"].(string)
			if m["reason"] != "OIDC_INVALID" {
				t.Fatalf("log line %s", line)
			}
		}
	}
	if auditID == "" || !strings.Contains(w.Body.String(), auditID) {
		t.Fatalf("no denial log line with the response's audit_id:\n%s\n%s", errs.String(), w.Body.String())
	}
	if strings.Contains(errs.String(), secretToken) {
		t.Fatalf("token in the log: %s", errs.String())
	}
}

func writeAgentConfig(t *testing.T, cloud string) string {
	t.Helper()
	cfg := "cloud: " + cloud + "\nmode: onboarding-agent\ngithub_api: http://127.0.0.1:1\n" +
		"agent:\n  owner_id: 42\n  broker_url: http://127.0.0.1:2\n  local_token_url: http://127.0.0.1:3/control/oidc/sign\n"
	p := filepath.Join(t.TempDir(), "agent.yaml")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBuildHandlerAgentModeServesAgentRoutesOnly(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "1")
	h, err := buildHandler(context.Background(), writeAgentConfig(t, "local"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/healthz": 200, "/callback": 400, "/import?state=s": 200, "/v1/tokens": 404, "/v1/apps/onboarding/claim": 404} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("GET %s: %d, want %d", path, rec.Code, want)
		}
	}
}

func TestBuildHandlerAgentModeLocalNeedsAllowLocal(t *testing.T) {
	t.Setenv("IBROKER_ALLOW_LOCAL", "")
	if _, err := buildHandler(context.Background(), writeAgentConfig(t, "local"), io.Discard); err == nil {
		t.Fatal("agent started on cloud local without IBROKER_ALLOW_LOCAL")
	}
}
