package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
	"github.com/leniva-ab/identity-broker/internal/server"
)

type fakeExchange struct {
	gotRaw string
	gotReq core.TokenRequest
	calls  int
	res    core.TokenResult
	be     *core.BrokerError
}

func (f *fakeExchange) Exchange(_ context.Context, raw string, req core.TokenRequest) (core.TokenResult, *core.BrokerError) {
	f.calls++
	f.gotRaw, f.gotReq = raw, req
	return f.res, f.be
}

type fakeOnboard struct {
	url      string
	be       *core.BrokerError
	gotRaw   string
	gotRole  string
	gotRot   bool
	page     []byte
	gotCode  string
	gotState string
	promotes int
	claim    onboarding.ClaimResponse
	gotTok   string
	gotRes   onboarding.ResultRequest
	res      onboarding.ResultResponse
}

func (f *fakeOnboard) Start(_ context.Context, raw, role string, rotate bool) (string, *core.BrokerError) {
	f.gotRaw, f.gotRole, f.gotRot = raw, role, rotate
	return f.url, f.be
}

func (f *fakeOnboard) Promote(_ context.Context, raw, role string) *core.BrokerError {
	f.gotRaw, f.gotRole, f.promotes = raw, role, f.promotes+1
	return f.be
}

func (f *fakeOnboard) Page(_ context.Context, state string) ([]byte, *core.BrokerError) {
	f.gotState = state
	return f.page, f.be
}

func (f *fakeOnboard) PageCSP() string { return "default-src 'none'; form-action https://gh.test" }

func (f *fakeOnboard) Callback(_ context.Context, code, state string) *core.BrokerError {
	f.gotCode, f.gotState = code, state
	return f.be
}

func (f *fakeOnboard) Claim(_ context.Context, tok, state string) (onboarding.ClaimResponse, *core.BrokerError) {
	f.gotTok, f.gotState = tok, state
	return f.claim, f.be
}

func (f *fakeOnboard) Result(_ context.Context, tok string, r onboarding.ResultRequest) (onboarding.ResultResponse, *core.BrokerError) {
	f.gotTok, f.gotRes = tok, r
	return f.res, f.be
}

func do(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var bearer = map[string]string{"Authorization": "Bearer abc.def.ghi"}

func TestRoutesPerMode(t *testing.T) {
	wh := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) })
	h := server.Handlers{
		Exchange: &fakeExchange{res: core.TokenResult{Token: "t"}}, Onboarding: &fakeOnboard{url: "u", page: []byte("<p>x</p>")},
		Webhooks: wh, Version: "v1",
	}
	cases := []struct {
		mode, method, path string
		want               int
		allow              string
	}{
		{"exchange", "POST", "/v1/tokens", 200, ""},
		{"exchange", "GET", "/v1/tokens", 405, "POST"},
		{"exchange", "POST", "/v1/webhooks/github", 202, ""},
		{"exchange", "GET", "/healthz", 200, ""},
		{"exchange", "POST", "/v1/apps/onboarding", 404, ""},
		{"exchange", "GET", "/v1/apps/callback", 404, ""},
		{"exchange", "POST", "/v1/apps/onboarding/claim", 404, ""},
		{"exchange", "POST", "/v1/apps/onboarding/result", 404, ""},
		{"onboarding", "POST", "/v1/apps/onboarding/claim", 200, ""},
		{"onboarding", "POST", "/v1/apps/onboarding/result", 200, ""},
		{"combined", "POST", "/v1/apps/onboarding/claim", 200, ""},
		{"exchange", "GET", "/nope", 404, ""},
		{"onboarding", "POST", "/v1/apps/onboarding", 200, ""},
		{"onboarding", "GET", "/v1/apps/onboarding/st1", 200, ""},
		{"onboarding", "GET", "/v1/apps/callback?code=c&state=s", 200, ""},
		{"onboarding", "GET", "/healthz", 200, ""},
		{"onboarding", "POST", "/healthz", 405, "GET"},
		{"onboarding", "POST", "/v1/tokens", 404, ""},
		{"onboarding", "POST", "/v1/webhooks/github", 404, ""},
		{"combined", "POST", "/v1/tokens", 200, ""},
		{"combined", "POST", "/v1/webhooks/github", 202, ""},
		{"combined", "POST", "/v1/apps/onboarding", 200, ""},
		{"combined", "GET", "/v1/apps/onboarding/st1", 200, ""},
		{"combined", "GET", "/v1/apps/callback?code=c&state=s", 200, ""},
		{"combined", "GET", "/healthz", 200, ""},
	}
	for _, c := range cases {
		body := ""
		if c.path == "/v1/tokens" {
			body = `{"role":"release"}`
		}
		if c.path == "/v1/apps/onboarding" {
			body = `{"role":"release"}`
		}
		if strings.HasSuffix(c.path, "/claim") {
			body = `{"state":"s"}`
		}
		if strings.HasSuffix(c.path, "/result") {
			body = `{"state":"s","outcome":"imported"}`
		}
		w := do(server.New(c.mode, h), c.method, c.path, body, bearer)
		if w.Code != c.want {
			t.Errorf("%s %s %s: %d want %d", c.mode, c.method, c.path, w.Code, c.want)
		}
		if got := w.Header().Get("Allow"); c.want == 405 && !strings.Contains(got, c.allow) {
			t.Errorf("%s %s: Allow=%q want %q", c.method, c.path, got, c.allow)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: missing nosniff", c.method, c.path)
		}
	}
}

func TestNilHandlersAre503(t *testing.T) {
	for _, c := range []struct{ mode, method, path string }{
		{"exchange", "POST", "/v1/tokens"},
		{"exchange", "POST", "/v1/webhooks/github"},
		{"onboarding", "POST", "/v1/apps/onboarding"},
		{"onboarding", "GET", "/v1/apps/onboarding/s"},
		{"onboarding", "GET", "/v1/apps/callback?code=a&state=b"},
		{"onboarding", "POST", "/v1/apps/onboarding/claim"},
		{"onboarding", "POST", "/v1/apps/onboarding/result"},
	} {
		w := do(server.New(c.mode, server.Handlers{}), c.method, c.path, `{"role":"r"}`, bearer)
		if w.Code != 503 || w.Body.String() != `{"reason":"STORE_UNAVAILABLE","audit_id":""}`+"\n" {
			t.Errorf("%s: %d %q", c.path, w.Code, w.Body.String())
		}
	}
}

func TestTokenSuccess(t *testing.T) {
	exp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	fx := &fakeExchange{res: core.TokenResult{
		Token: "tok", ExpiresAt: exp, Repositories: []string{"o/a"}, Permissions: core.Permissions{"contents": "read"},
		PolicyBundle: "sha256:ab", AuditID: "aud1",
	}}
	h := server.New("exchange", server.Handlers{Exchange: fx})
	body := `{"role":"release","repositories":["a"],"permissions":{"contents":"read"}}`
	w := do(h, "POST", "/v1/tokens", body, map[string]string{"Authorization": "bEaReR  xyz "})
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v", w.Header())
	}
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"token", "expires_at", "repositories", "permissions", "policy_bundle", "audit_id"} {
		if _, ok := got[k]; !ok {
			t.Errorf("missing key %s", k)
		}
	}
	if got["expires_at"] != "2026-01-02T03:04:05Z" || len(got) != 6 {
		t.Errorf("got %v", got)
	}
	if fx.gotRaw != "xyz" || fx.gotReq.Role != "release" || fx.gotReq.Repositories[0] != "a" || fx.gotReq.Permissions["contents"] != "read" {
		t.Errorf("passed %q %+v", fx.gotRaw, fx.gotReq)
	}
}

func TestTokenBodyLimits(t *testing.T) {
	fx := &fakeExchange{}
	h := server.New("exchange", server.Handlers{Exchange: fx})
	big := `{"role":"r","repositories":["` + strings.Repeat("a", 64<<10) + `"]}`
	for name, body := range map[string]string{
		"unknown field": `{"role":"r","extra":1}`,
		"trailing":      `{"role":"r"} {"role":"r"}`,
		"trailing junk": `{"role":"r"}x`,
		"empty":         ``,
		"no role":       `{"repositories":[]}`,
		"blank role":    `{"role":"  "}`,
		"not json":      `nope`,
		"too big":       big,
		"wrong type":    `{"role":5}`,
	} {
		w := do(h, "POST", "/v1/tokens", body, bearer)
		if w.Code != 400 || w.Body.String() != `{"reason":"BAD_REQUEST","audit_id":""}`+"\n" {
			t.Errorf("%s: %d %q", name, w.Code, w.Body.String())
		}
	}
	if fx.calls != 0 {
		t.Fatalf("exchange called %d times", fx.calls)
	}
}

func TestEdgeRejectionsAreAudited(t *testing.T) {
	au := memory.NewAudit()
	h := server.New("combined", server.Handlers{
		Exchange: &fakeExchange{}, Onboarding: &fakeOnboard{}, Audit: au,
		NewID: func() string { return "edge-" + strconv.Itoa(len(au.Records())+1) },
	})
	cases := []struct {
		name, method, path, body string
		hdr                      map[string]string
		status                   int
		reason                   string
	}{
		{"tokens no bearer", "POST", "/v1/tokens", `{"role":"r"}`, nil, 401, "OIDC_INVALID"},
		{"tokens bad body", "POST", "/v1/tokens", `nope`, bearer, 400, "BAD_REQUEST"},
		{"onboarding no bearer", "POST", "/v1/apps/onboarding", `{"role":"r"}`, nil, 401, "OIDC_INVALID"},
		{"onboarding bad body", "POST", "/v1/apps/onboarding", `{}`, bearer, 400, "BAD_REQUEST"},
		{"callback no code", "GET", "/v1/apps/callback", ``, nil, 400, "BAD_REQUEST"},
	}
	for i, c := range cases {
		w := do(h, c.method, c.path, c.body, c.hdr)
		var body struct{ Reason, AuditID string }
		if err := json.Unmarshal(w.Body.Bytes(), &struct {
			Reason  *string `json:"reason"`
			AuditID *string `json:"audit_id"`
		}{&body.Reason, &body.AuditID}); err != nil {
			t.Fatal(err)
		}
		recs := au.Records()
		if w.Code != c.status || body.Reason != c.reason || body.AuditID == "" || len(recs) != i+1 {
			t.Fatalf("%s: %d %+v records=%d", c.name, w.Code, body, len(recs))
		}
		last := recs[i]
		if last.ID != body.AuditID || last.Kind != "deny" || last.Decision != "deny" || last.Reason != c.reason {
			t.Fatalf("%s: audit record %+v", c.name, last)
		}
	}
}

func TestMissingBearer(t *testing.T) {
	fx := &fakeExchange{}
	h := server.New("exchange", server.Handlers{Exchange: fx})
	for _, auth := range []string{"", "Basic abc", "Bearer", "Bearer  ", "Token abc"} {
		hdr := map[string]string{}
		if auth != "" {
			hdr["Authorization"] = auth
		}
		w := do(h, "POST", "/v1/tokens", `{"role":"r"}`, hdr)
		if w.Code != 401 || w.Body.String() != `{"reason":"OIDC_INVALID","audit_id":""}`+"\n" {
			t.Errorf("%q: %d %q", auth, w.Code, w.Body.String())
		}
	}
	if fx.calls != 0 {
		t.Fatal("exchange called")
	}
}

func TestErrorShape(t *testing.T) {
	be := core.Deny(403, core.ReasonNoMatchingRule).WithErr(io.ErrUnexpectedEOF)
	be.Matcher = "secret-matcher"
	be.AuditID = "aud9"
	h := server.New("exchange", server.Handlers{Exchange: &fakeExchange{be: be}})
	w := do(h, "POST", "/v1/tokens", `{"role":"r"}`, bearer)
	if w.Code != 403 {
		t.Fatalf("%d", w.Code)
	}
	if got := w.Body.String(); got != `{"reason":"NO_MATCHING_RULE","audit_id":"aud9"}`+"\n" {
		t.Fatalf("body %q", got)
	}
	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers %v", w.Header())
	}
}

func TestHealthz(t *testing.T) {
	h := server.New("exchange", server.Handlers{Version: "v9", BundleSHAs: []string{"sha256:a", "sha256:b"}})
	w := do(h, "GET", "/healthz", "", nil)
	if w.Code != 200 || w.Body.String() != `{"version":"v9","bundles":["sha256:a","sha256:b"]}`+"\n" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	w = do(server.New("exchange", server.Handlers{Version: "v"}), "GET", "/healthz", "", nil)
	if w.Body.String() != `{"version":"v","bundles":[]}`+"\n" {
		t.Fatalf("%q", w.Body.String())
	}
}

func TestWebhookBodyCap(t *testing.T) {
	var n int64
	var rerr error
	wh := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, rerr = io.Copy(io.Discard, r.Body)
	})
	h := server.New("exchange", server.Handlers{Webhooks: wh})
	do(h, "POST", "/v1/webhooks/github", strings.Repeat("x", 25<<20+10), nil)
	if rerr == nil || n > 25<<20 {
		t.Fatalf("n=%d err=%v", n, rerr)
	}
}

func TestOnboarding(t *testing.T) {
	fo := &fakeOnboard{url: "https://x/y", page: []byte("<html>p</html>")}
	h := server.New("onboarding", server.Handlers{Onboarding: fo})
	w := do(h, "POST", "/v1/apps/onboarding", `{"role":"release","rotate":true}`, bearer)
	if w.Code != 200 || w.Body.String() != `{"url":"https://x/y"}`+"\n" || fo.gotRaw != "abc.def.ghi" || fo.gotRole != "release" || !fo.gotRot {
		t.Fatalf("%d %q %+v", w.Code, w.Body.String(), fo)
	}
	w = do(h, "POST", "/v1/apps/onboarding", `{"role":"release","promote":true}`, bearer)
	if w.Code != 200 || w.Body.String() != `{"promoted":true}`+"\n" || fo.promotes != 1 || fo.gotRole != "release" {
		t.Fatalf("promote %d %q %+v", w.Code, w.Body.String(), fo)
	}
	if w := do(h, "POST", "/v1/apps/onboarding", `{"role":"release","promote":true,"rotate":true}`, bearer); w.Code != 400 || fo.promotes != 1 {
		t.Errorf("rotate and promote together: %d", w.Code)
	}
	for name, body := range map[string]string{
		"unknown": `{"role":"r","x":1}`, "no role": `{}`, "big": `{"role":"` + strings.Repeat("a", 4<<10) + `"}`,
	} {
		if w := do(h, "POST", "/v1/apps/onboarding", body, bearer); w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := do(h, "POST", "/v1/apps/onboarding", `{"role":"r"}`, nil); w.Code != 401 {
		t.Errorf("no bearer: %d", w.Code)
	}
	w = do(h, "GET", "/v1/apps/onboarding/st-1", "", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Body.String() != "<html>p</html>" || fo.gotState != "st-1" {
		t.Fatalf("page %d %v %q", w.Code, w.Header(), w.Body)
	}
	for k, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'; form-action https://gh.test",
		"Referrer-Policy":         "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("page %s = %q, want %q", k, got, want)
		}
	}
	w = do(h, "GET", "/v1/apps/callback?code=c1&state=s1", "", nil)
	for k, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'",
		"Referrer-Policy":         "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
	} {
		if got := w.Header().Get(k); got != want {
			t.Errorf("callback %s = %q, want %q", k, got, want)
		}
	}
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || !strings.Contains(w.Body.String(), "App registered.") || fo.gotCode != "c1" || fo.gotState != "s1" {
		t.Fatalf("callback %d %q", w.Code, w.Body)
	}
	if w := do(h, "GET", "/v1/apps/callback?code=c1", "", nil); w.Code != 400 {
		t.Errorf("no state: %d", w.Code)
	}
	fo.be = core.Deny(409, core.ReasonAlreadyOnboarded)
	fo.be.AuditID = "a1"
	w = do(h, "GET", "/v1/apps/callback?code=c&state=s", "", nil)
	if w.Code != 409 || w.Body.String() != `{"reason":"ALREADY_ONBOARDED","audit_id":"a1"}`+"\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

func TestAgentClaimAndResult(t *testing.T) {
	fo := &fakeOnboard{claim: onboarding.ClaimResponse{
		OwnerID: 9, OwnerLogin: "acme", Role: "installer", Rotate: true, KeyRef: "k", SecretName: "k-webhook",
		Permissions: core.Permissions{"contents": "read"}, Events: []string{"push"}, Enterprise: "ent",
	}}
	h := server.New("onboarding", server.Handlers{Onboarding: fo})

	w := do(h, "POST", "/v1/apps/onboarding/claim", `{"state":"s1"}`, map[string]string{"Authorization": "Bearer agent.tok"})
	want := `{"owner_id":9,"owner_login":"acme","role":"installer","rotate":true,"key_ref":"k","secret_name":"k-webhook",` +
		`"permissions":{"contents":"read"},"events":["push"],"enterprise":"ent"}` + "\n"
	if w.Code != 200 || w.Body.String() != want || fo.gotTok != "agent.tok" || fo.gotState != "s1" {
		t.Fatalf("claim %d %q tok=%q state=%q", w.Code, w.Body, fo.gotTok, fo.gotState)
	}

	w = do(h, "POST", "/v1/apps/onboarding/result", `{"state":"s1","app_id":5,"client_id":"c","slug":"a-b","outcome":"imported"}`, map[string]string{"Authorization": "Bearer agent.tok"})
	if w.Code != 200 || w.Body.String() != `{"status":"ok","install_url":"","repositories":[],"note":""}`+"\n" ||
		fo.gotRes != (onboarding.ResultRequest{State: "s1", AppID: 5, ClientID: "c", Slug: "a-b", Outcome: "imported"}) {
		t.Fatalf("result %d %q %+v", w.Code, w.Body, fo.gotRes)
	}

	fo.res = onboarding.ResultResponse{InstallURL: "https://github.com/apps/a-b/installations/new", Repositories: []string{"r1", "r2"}, Note: "n"}
	w = do(h, "POST", "/v1/apps/onboarding/result", `{"state":"s1","app_id":5,"client_id":"c","slug":"a-b","outcome":"imported"}`, map[string]string{"Authorization": "Bearer agent.tok"})
	if w.Code != 200 || w.Body.String() != `{"status":"ok","install_url":"https://github.com/apps/a-b/installations/new","repositories":["r1","r2"],"note":"n"}`+"\n" {
		t.Fatalf("result with install %d %q", w.Code, w.Body)
	}

	for _, path := range []string{"/v1/apps/onboarding/claim", "/v1/apps/onboarding/result"} {
		if w := do(h, "POST", path, `{"state":"s1","outcome":"imported"}`, nil); w.Code != 403 || !strings.Contains(w.Body.String(), "AGENT_IDENTITY_INVALID") {
			t.Errorf("%s without bearer: %d %q", path, w.Code, w.Body)
		}
		for _, body := range []string{``, `{}`, `{"state":"s","x":1}`, `{"state":"s"} {}`} {
			if w := do(h, "POST", path, body, bearer); w.Code != 400 {
				t.Errorf("%s body %q: %d", path, body, w.Code)
			}
		}
	}

	fo.be = core.Deny(403, core.ReasonAgentIdentityInvalid)
	fo.be.AuditID = "a2"
	w = do(h, "POST", "/v1/apps/onboarding/claim", `{"state":"s"}`, bearer)
	if w.Code != 403 || w.Body.String() != `{"reason":"AGENT_IDENTITY_INVALID","audit_id":"a2"}`+"\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}
