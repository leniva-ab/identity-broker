package agent_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/agent"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/fake"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	scmgh "github.com/leniva-ab/identity-broker/internal/scm/github"
	secrets "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
)

const (
	ownerID    = 42
	state      = "state-1"
	keyRef     = "42-deps-approve"
	secretName = "42-deps-approve-webhook"
	agentToken = "agent-token"
	clientSec  = "client-secret-never-stored"
	hookSecret = "hook-secret-value"
	enterprise = "acme-ent"
)

var (
	keyOnce sync.Once
	theKey  *rsa.PrivateKey
)

func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		theKey = k
	})
	return theKey
}

func pkcs1PEM(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

// recSecrets records every Put so a test can assert what was and was not written.
type recSecrets struct {
	*secrets.Secrets
	mu   sync.Mutex
	puts map[string][]byte
}

func (r *recSecrets) Put(ctx context.Context, name string, v []byte) error {
	r.mu.Lock()
	r.puts[name] = append([]byte(nil), v...)
	r.mu.Unlock()
	return r.Secrets.Put(ctx, name, v)
}

type resultBody struct {
	State    string `json:"state"`
	AppID    int64  `json:"app_id"`
	ClientID string `json:"client_id"`
	Slug     string `json:"slug"`
	Outcome  string `json:"outcome"`
}

// fakeBroker answers claim and result and records what the agent sends.
type fakeBroker struct {
	srv         *httptest.Server
	mu          sync.Mutex
	claim       map[string]any
	claimStatus int
	claims      int
	results     []resultBody
	bearers     []string
	resultReply string
}

func newBroker(t *testing.T, claim map[string]any) *fakeBroker {
	t.Helper()
	b := &fakeBroker{claim: claim, claimStatus: 200, resultReply: `{"status":"ok"}`}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/apps/onboarding/claim", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.claims++
		b.bearers = append(b.bearers, r.Header.Get("Authorization"))
		var in struct{ State string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if b.claimStatus != 200 || in.State != state {
			http.Error(w, `{"reason":"BAD_REQUEST"}`, max(b.claimStatus, 400))
			return
		}
		_ = json.NewEncoder(w).Encode(b.claim)
	})
	mux.HandleFunc("POST /v1/apps/onboarding/result", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.bearers = append(b.bearers, r.Header.Get("Authorization"))
		var in resultBody
		_ = json.NewDecoder(r.Body).Decode(&in)
		b.results = append(b.results, in)
		_, _ = io.WriteString(w, b.resultReply)
	})
	b.srv = httptest.NewServer(mux)
	t.Cleanup(b.srv.Close)
	return b
}

func (b *fakeBroker) lastResult(t *testing.T) resultBody {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.results) != 1 {
		t.Fatalf("results reported: %+v", b.results)
	}
	return b.results[0]
}

func manifestClaim(extra map[string]any) map[string]any {
	c := map[string]any{
		"owner_id": ownerID, "owner_login": "acme", "role": "deps-approve", "rotate": false,
		"key_ref": keyRef, "secret_name": secretName,
		"permissions": map[string]string{"pull_requests": "write"}, "events": []string{"pull_request"},
		"enterprise": "",
	}
	for k, v := range extra {
		c[k] = v
	}
	return c
}

type fx struct {
	t      *testing.T
	gh     *fakegh.Server
	broker *fakeBroker
	kc     *fake.Custody
	sec    *recSecrets
	h      http.Handler
	scm    core.SCM
}

type option func(*fx, *agent.Deps)

func newFx(t *testing.T, claim map[string]any, opts ...option) *fx {
	t.Helper()
	f := &fx{t: t, gh: fakegh.New(t), broker: newBroker(t, claim), kc: fake.New()}
	f.sec = &recSecrets{Secrets: secrets.NewSecrets(), puts: map[string][]byte{}}
	f.scm = scmgh.New(f.gh.URL, http.DefaultClient)
	f.kc.Create(keyRef)
	f.kc.Create("42-installer")
	d := agent.Deps{
		Config: agent.Config{OwnerID: ownerID, BrokerURL: f.broker.srv.URL},
		Token:  func(context.Context) (string, error) { return agentToken, nil },
		HTTP:   http.DefaultClient, SCM: f.scm, Custody: f.kc, Secrets: f.sec, Logger: oplog.Nop(),
	}
	for _, o := range opts {
		o(f, &d)
	}
	f.h = agent.New(d)
	return f
}

func (f *fx) convert(code string, mut func(*core.Conversion)) {
	f.t.Helper()
	c := core.Conversion{
		AppID: 700, OwnerID: ownerID, OwnerLogin: "acme", Slug: "acme-deps-approve", ClientID: "Iv1.abc",
		PEM: pkcs1PEM(testKey(f.t)), WebhookSecret: []byte(hookSecret), ClientSecret: []byte(clientSec),
		Permissions: core.Permissions{"pull_requests": "write"}, Events: []string{"pull_request"},
	}
	if mut != nil {
		mut(&c)
	}
	f.gh.SetConversion(code, c)
}

func (f *fx) callback(code, st string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest("GET", "/callback?code="+code+"&state="+st, nil))
	return rec
}

func (f *fx) wantKey(ref string, want core.KeyState) {
	f.t.Helper()
	got, err := f.kc.Describe(context.Background(), ref)
	if err != nil || got != want {
		f.t.Fatalf("custody %s: %v err=%v, want %v", ref, got, err, want)
	}
}

func (f *fx) noSecrets() {
	f.t.Helper()
	if len(f.sec.puts) != 0 {
		f.t.Fatalf("secrets written: %v", f.sec.puts)
	}
}

func TestAgentImportsAndReports(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	f.convert("c1", nil)

	rec := f.callback("c1", state)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "imported") {
		t.Fatalf("callback: %d %s", rec.Code, rec.Body)
	}
	f.wantKey(keyRef, core.KeyEnabled)
	if got := string(f.sec.puts[secretName]); got != hookSecret || len(f.sec.puts) != 1 {
		t.Fatalf("secret puts %v", f.sec.puts)
	}
	for name, v := range f.sec.puts {
		if strings.Contains(string(v), clientSec) {
			t.Fatalf("client secret stored under %s", name)
		}
	}
	r := f.broker.lastResult(t)
	if r != (resultBody{State: state, AppID: 700, ClientID: "Iv1.abc", Slug: "acme-deps-approve", Outcome: "imported"}) {
		t.Fatalf("result %+v", r)
	}
	for _, b := range f.broker.bearers {
		if b != "Bearer "+agentToken {
			t.Fatalf("bearer %q", b)
		}
	}
	for _, leak := range []string{clientSec, hookSecret, "PRIVATE KEY"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Fatalf("page leaks %q", leak)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("csp %q", csp)
	}
}

func TestAgentNoWebhookSecretForPlainRole(t *testing.T) {
	f := newFx(t, manifestClaim(map[string]any{"secret_name": ""}))
	f.convert("c1", func(c *core.Conversion) { c.WebhookSecret = nil })
	if rec := f.callback("c1", state); rec.Code != 200 {
		t.Fatalf("callback: %d", rec.Code)
	}
	f.noSecrets()
	f.wantKey(keyRef, core.KeyEnabled)
}

func TestAgentForeignOwner(t *testing.T) { // A-34
	for name, mut := range map[string]func(*core.Conversion){
		"owner":       func(c *core.Conversion) { c.OwnerID = 999 },
		"permissions": func(c *core.Conversion) { c.Permissions = core.Permissions{"contents": "write"} },
		"events":      func(c *core.Conversion) { c.Events = []string{"push"} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, manifestClaim(nil))
			f.convert("c1", mut)
			if rec := f.callback("c1", state); rec.Code < 400 {
				t.Fatalf("callback: %d", rec.Code)
			}
			if r := f.broker.lastResult(t); r.Outcome != "MANIFEST_MISMATCH" {
				t.Fatalf("result %+v", r)
			}
			f.wantKey(keyRef, core.KeyEmpty)
			f.noSecrets()
		})
	}
}

func TestAgentSlotNotEmpty(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	f.convert("c1", nil)
	der, _ := x509.MarshalPKCS8PrivateKey(testKey(t))
	if err := f.kc.Import(context.Background(), keyRef, der); err != nil {
		t.Fatal(err)
	}
	if rec := f.callback("c1", state); rec.Code < 400 {
		t.Fatalf("callback: %d", rec.Code)
	}
	if r := f.broker.lastResult(t); r.Outcome != "IMPORT_FAILED" {
		t.Fatalf("result %+v", r)
	}
	f.noSecrets()
}

func TestAgentBadKeyReportsImportFailed(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	f.convert("c1", func(c *core.Conversion) { c.PEM = []byte("not a pem") })
	if rec := f.callback("c1", state); rec.Code < 400 {
		t.Fatalf("callback: %d", rec.Code)
	}
	if r := f.broker.lastResult(t); r.Outcome != "IMPORT_FAILED" {
		t.Fatalf("result %+v", r)
	}
	f.wantKey(keyRef, core.KeyEmpty)
}

func TestAgentRefusesForeignClaim(t *testing.T) {
	for name, claim := range map[string]map[string]any{
		"other owner":       manifestClaim(map[string]any{"owner_id": 7}),
		"key outside place": manifestClaim(map[string]any{"key_ref": "projects/x/locations/l/keyRings/other/cryptoKeys/42-deps-approve"}),
		"installer role":    manifestClaim(map[string]any{"role": "installer", "enterprise": enterprise}),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, claim)
			f.convert("c1", nil)
			if rec := f.callback("c1", state); rec.Code < 400 {
				t.Fatalf("callback: %d", rec.Code)
			}
			f.wantKey(keyRef, core.KeyEmpty)
			f.noSecrets()
			for _, rq := range f.gh.Requests() {
				if strings.Contains(rq.Path, "conversions") {
					t.Fatal("manifest converted for a refused claim")
				}
			}
		})
	}
}

func TestAgentClaimRefused(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	f.convert("c1", nil)
	f.broker.claimStatus = 403
	if rec := f.callback("c1", state); rec.Code < 400 {
		t.Fatalf("callback: %d", rec.Code)
	}
	f.wantKey(keyRef, core.KeyEmpty)
	f.noSecrets()
	if len(f.broker.results) != 0 {
		t.Fatalf("result reported without a claim: %+v", f.broker.results)
	}
}

func TestAgentCallbackNeedsCodeAndState(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	for _, q := range []string{"/callback", "/callback?code=c1", "/callback?state=" + state} {
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, httptest.NewRequest("GET", q, nil))
		if rec.Code != 400 {
			t.Fatalf("%s: %d", q, rec.Code)
		}
	}
	if f.broker.claims != 0 {
		t.Fatal("broker called for a malformed callback")
	}
}

func TestAgentHealthz(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatalf("healthz %d", rec.Code)
	}
}

func TestAgentDonePageShowsInstallInfo(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	f.broker.resultReply = `{"status":"ok","install_url":"https://github.com/apps/acme-deps-approve/installations/new","repositories":["acme/one","acme/<b>two"],"note":"all repositories except: <i>org-config</i>"}`
	f.convert("c1", nil)
	rec := f.callback("c1", state)
	body := rec.Body.String()
	if !strings.Contains(body, "https://github.com/apps/acme-deps-approve/installations/new") || !strings.Contains(body, "acme/one") {
		t.Fatalf("no install info: %s", body)
	}
	if strings.Contains(body, "<b>two") || strings.Contains(body, "<i>org-config") {
		t.Fatal("repository name or note not escaped")
	}
	if !strings.Contains(body, "all repositories except: &lt;i&gt;org-config&lt;/i&gt;") {
		t.Fatalf("note missing: %s", body)
	}
}

// wipeSCM returns a conversion whose slices the test keeps, to see them wiped.
type wipeSCM struct {
	core.SCM
	conv core.Conversion
}

func (w *wipeSCM) ConvertManifest(context.Context, string) (core.Conversion, error) {
	return w.conv, nil
}

func TestAgentWipesBuffers(t *testing.T) {
	pemBytes := pkcs1PEM(testKey(t))
	conv := core.Conversion{
		AppID: 700, OwnerID: ownerID, Slug: "s", ClientID: "Iv1.abc", PEM: pemBytes,
		WebhookSecret: []byte(hookSecret), ClientSecret: []byte(clientSec),
		Permissions: core.Permissions{"pull_requests": "write"}, Events: []string{"pull_request"},
	}
	w := &wipeSCM{conv: conv}
	f := newFx(t, manifestClaim(nil), func(f *fx, d *agent.Deps) { w.SCM = f.scm; d.SCM = w })
	if rec := f.callback("c1", state); rec.Code != 200 {
		t.Fatalf("callback: %d", rec.Code)
	}
	for name, b := range map[string][]byte{"pem": conv.PEM, "webhook secret": conv.WebhookSecret, "client secret": conv.ClientSecret} {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Errorf("%s not wiped: %q", name, b[:min(len(b), 8)])
		}
	}
}

// --- installer upload (SPEC 7.1) ---

func installerClaim() map[string]any {
	return manifestClaim(map[string]any{
		"role": "installer", "key_ref": "42-installer", "secret_name": "", "enterprise": enterprise,
		"permissions": map[string]string{}, "events": []string{},
	})
}

func (f *fx) trustInstaller(mut func(*core.AppInfo)) {
	f.t.Helper()
	info := core.AppInfo{ID: 900, OwnerID: 5, OwnerType: "Enterprise", OwnerSlug: enterprise, Slug: "ent-installer", ClientID: "Iv1.inst"}
	if mut != nil {
		mut(&info)
	}
	f.gh.TrustAppKey(900, &testKey(f.t).PublicKey)
	f.gh.SetApp(900, info)
}

func (f *fx) upload(st, appID string, key []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("app_id", appID)
	fw, _ := mw.CreateFormFile("key", "installer.pem")
	_, _ = fw.Write(key)
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/import?state="+st, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func TestAgentImportFormPage(t *testing.T) {
	f := newFx(t, installerClaim())
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest("GET", "/import?state="+state, nil))
	body := rec.Body.String()
	if rec.Code != 200 || !strings.Contains(body, `enctype="multipart/form-data"`) || !strings.Contains(body, "/import?state="+state) {
		t.Fatalf("form: %d %s", rec.Code, body)
	}
	if f.broker.claims != 0 {
		t.Fatal("form page must not claim the state")
	}
}

func TestAgentInstallerUpload(t *testing.T) {
	f := newFx(t, installerClaim())
	f.trustInstaller(nil)
	rec := f.upload(state, "900", pkcs1PEM(testKey(t)))
	if rec.Code != 200 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	f.wantKey("42-installer", core.KeyEnabled)
	if r := f.broker.lastResult(t); r != (resultBody{State: state, AppID: 900, ClientID: "Iv1.inst", Slug: "ent-installer", Outcome: "imported"}) {
		t.Fatalf("result %+v", r)
	}
	f.noSecrets()
}

func TestAgentInstallerUploadPKCS8(t *testing.T) {
	f := newFx(t, installerClaim())
	f.trustInstaller(nil)
	der, _ := x509.MarshalPKCS8PrivateKey(testKey(t))
	if rec := f.upload(state, "900", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); rec.Code != 200 {
		t.Fatalf("upload: %d", rec.Code)
	}
	f.wantKey("42-installer", core.KeyEnabled)
}

func TestAgentUploadOnlyForInstaller(t *testing.T) {
	f := newFx(t, manifestClaim(nil))
	f.gh.TrustAppKey(900, &testKey(t).PublicKey)
	rec := f.upload(state, "900", pkcs1PEM(testKey(t)))
	if rec.Code != 400 {
		t.Fatalf("upload for role deps-approve: %d", rec.Code)
	}
	f.wantKey(keyRef, core.KeyEmpty)
}

func TestAgentUploadRefusals(t *testing.T) { // A-41
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, tc := range map[string]struct {
		state, appID string
		key          func() []byte
		app          func(*core.AppInfo)
		claimStatus  int
	}{
		"state not claimable": {state: "wrong", appID: "900", key: func() []byte { return pkcs1PEM(testKey(t)) }},
		"claim refused":       {state: state, appID: "900", key: func() []byte { return pkcs1PEM(testKey(t)) }, claimStatus: 403},
		"other enterprise":    {state: state, appID: "900", key: func() []byte { return pkcs1PEM(testKey(t)) }, app: func(a *core.AppInfo) { a.OwnerSlug = "rival" }},
		"org owned app":       {state: state, appID: "900", key: func() []byte { return pkcs1PEM(testKey(t)) }, app: func(a *core.AppInfo) { a.OwnerType, a.OwnerLogin, a.OwnerSlug = "Organization", enterprise, "" }},
		"other app id":        {state: state, appID: "901", key: func() []byte { return pkcs1PEM(testKey(t)) }},
		"key not the app's":   {state: state, appID: "900", key: func() []byte { return pkcs1PEM(other) }},
		"not a key":           {state: state, appID: "900", key: func() []byte { return []byte("junk") }},
		"bad app id":          {state: state, appID: "x", key: func() []byte { return pkcs1PEM(testKey(t)) }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, installerClaim())
			f.trustInstaller(tc.app)
			if tc.claimStatus != 0 {
				f.broker.claimStatus = tc.claimStatus
			}
			if rec := f.upload(tc.state, tc.appID, tc.key()); rec.Code < 400 {
				t.Fatalf("upload accepted: %d", rec.Code)
			}
			f.wantKey("42-installer", core.KeyEmpty)
			f.noSecrets()
			for _, r := range f.broker.results {
				if r.Outcome == "imported" {
					t.Fatalf("imported reported: %+v", r)
				}
			}
		})
	}
}

func TestAgentUploadTooLarge(t *testing.T) {
	f := newFx(t, installerClaim())
	f.trustInstaller(nil)
	if rec := f.upload(state, "900", bytes.Repeat([]byte("a"), 1<<20)); rec.Code < 400 {
		t.Fatalf("upload accepted: %d", rec.Code)
	}
	f.wantKey("42-installer", core.KeyEmpty)
	if f.broker.claims != 0 {
		t.Fatal("state claimed for an oversized upload")
	}
}

func TestAgentKeyNotTheAppsIsReportedAsMismatch(t *testing.T) {
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := newFx(t, installerClaim())
	f.trustInstaller(nil)
	if rec := f.upload(state, "900", pkcs1PEM(other)); rec.Code < 400 {
		t.Fatalf("upload accepted: %d", rec.Code)
	}
	if r := f.broker.lastResult(t); r.Outcome != "KEY_APP_MISMATCH" {
		t.Fatalf("result %+v", r)
	}
}

func TestAgentEnterpriseSlugMatchPasses(t *testing.T) {
	f := newFx(t, installerClaim())
	f.trustInstaller(func(a *core.AppInfo) { a.OwnerLogin = "" })
	if rec := f.upload(state, "900", pkcs1PEM(testKey(t))); rec.Code != 200 {
		t.Fatalf("upload: %d", rec.Code)
	}
}

// cancelSCM cancels the request context as the conversion starts, like a closed browser tab.
type cancelSCM struct {
	core.SCM
	cancel context.CancelFunc
}

func (c *cancelSCM) ConvertManifest(ctx context.Context, code string) (core.Conversion, error) {
	c.cancel()
	return c.SCM.ConvertManifest(context.WithoutCancel(ctx), code)
}

// ctxCustody fails like a real adapter does when its context is cancelled.
type ctxCustody struct{ *fake.Custody }

func (c ctxCustody) Describe(ctx context.Context, ref string) (core.KeyState, error) {
	if err := ctx.Err(); err != nil {
		return core.KeyMissing, err
	}
	return c.Custody.Describe(ctx, ref)
}

func (c ctxCustody) Import(ctx context.Context, ref string, der []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Custody.Import(ctx, ref, der)
}

func TestAgentFinishesAfterBrowserDisconnect(t *testing.T) {
	cs := &cancelSCM{}
	f := newFx(t, manifestClaim(nil), func(f *fx, d *agent.Deps) {
		cs.SCM = f.scm
		d.SCM, d.Custody = cs, ctxCustody{f.kc}
	})
	f.convert("c1", nil)
	ctx, cancel := context.WithCancel(context.Background())
	cs.cancel = cancel
	req := httptest.NewRequest("GET", "/callback?code=c1&state="+state, nil).WithContext(ctx)
	f.h.ServeHTTP(httptest.NewRecorder(), req)
	f.wantKey(keyRef, core.KeyEnabled)
	if r := f.broker.lastResult(t); r.Outcome != "imported" {
		t.Fatalf("result %+v", r)
	}
}
