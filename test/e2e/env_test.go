package e2e

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/agent"
	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/app"
	auditmem "github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	custodyfake "github.com/leniva-ab/identity-broker/internal/custody/fake"
	idgithub "github.com/leniva-ab/identity-broker/internal/identity/github"
	"github.com/leniva-ab/identity-broker/internal/policy"
	scmgithub "github.com/leniva-ab/identity-broker/internal/scm/github"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	storemem "github.com/leniva-ab/identity-broker/internal/store/memory"
	"github.com/leniva-ab/identity-broker/internal/trace"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

const (
	audience   = "https://broker.e2e.test"
	ownerID    = int64(9000001)
	otherOwner = int64(9000002)
	policyRepo = int64(1000001)
	botID      = int64(49699333)
	headSHA    = "1111111111111111111111111111111111111111"

	repoA    = int64(3000001) // leniva-ab/service-a
	repoB    = int64(3000002)
	repoApp  = int64(2000002) // leniva-ab/platform-app
	repoOrg  = int64(2000001) // leniva-ab/org-config
	repoNew  = int64(5000001) // empty repository
	repoFull = int64(5000002) // repository that already has commits
	repoFor  = int64(4000001) // belongs to another owner
	repoMan  = int64(2000004) // leniva-ab/platform-manifest

	// agentSA is the identity the bundle's owner.yaml registers for the onboarding agent.
	agentSA = "ibroker-agent@e2e.iam.gserviceaccount.com"

	wfRelease = "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main"
	wfOnboard = "leniva-ab/identity-broker-policy/.github/workflows/onboard.yml@refs/heads/main"
)

var (
	keyOnce sync.Once
	keyVal  *rsa.PrivateKey
	keyPEM  []byte
)

// sharedKey is generated once per run: every App of a scenario can reuse one key because the
// fake GitHub trusts a key per App ID and custody holds one slot per role.
func sharedKey(t testing.TB) (*rsa.PrivateKey, []byte) {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		keyVal = k
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	})
	return keyVal, keyPEM
}

var (
	bundleOnce sync.Once
	bundlePath string
	bundleSHA  string
	bundleDir  string
)

func policyDir() string { return filepath.Join("testdata", "policy") }

func buildBundle(t testing.TB) (string, string) {
	bundleOnce.Do(func() {
		dir, err := os.MkdirTemp("", "ibroker-e2e-bundle")
		if err != nil {
			t.Fatal(err)
		}
		bundleDir = dir
		var buf bytes.Buffer
		sha, err := policy.BuildArchive(policyDir(), &buf)
		if err != nil {
			t.Fatalf("build bundle: %v", err)
		}
		bundlePath = filepath.Join(dir, "bundle.tar.gz")
		if err := os.WriteFile(bundlePath, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		bundleSHA = sha
	})
	return bundlePath, bundleSHA
}

// faults are switches the scenarios flip to make a dependency fail.
type faults struct {
	kms, store atomic.Bool
	skew       atomic.Int64 // added to the clock the onboarding state expiry sees

	mu      sync.Mutex
	written []string // every value the broker handed to the store, for the A-13 sweep
}

func (f *faults) record(v any) {
	b, _ := json.Marshal(v)
	f.mu.Lock()
	f.written = append(f.written, string(b))
	f.mu.Unlock()
}

var errDown = fmt.Errorf("%w: injected", core.ErrUnavailable)

type flakyCustody struct {
	core.KeyCustody
	f *faults
}

func (c flakyCustody) SignPKCS1v15SHA256(ctx context.Context, ref string, d [32]byte) ([]byte, error) {
	if c.f.kms.Load() {
		return nil, errDown
	}
	return c.KeyCustody.SignPKCS1v15SHA256(ctx, ref, d)
}

type flakyStore struct {
	core.StateStore
	f *faults
}

func (s flakyStore) PutRegistration(ctx context.Context, reg core.Registration) error {
	s.f.record(reg)
	return s.StateStore.PutRegistration(ctx, reg)
}

func (s flakyStore) PutOnboardingState(ctx context.Context, st core.OnboardingState) error {
	s.f.record(st)
	return s.StateStore.PutOnboardingState(ctx, st)
}

func (s flakyStore) Reserve(ctx context.Context, kind, key string, exp time.Time) (bool, error) {
	s.f.record([]any{kind, key, exp})
	if s.f.store.Load() {
		return false, errDown
	}
	return s.StateStore.Reserve(ctx, kind, key, exp)
}

func (s flakyStore) skewed(now time.Time) time.Time { return now.Add(time.Duration(s.f.skew.Load())) }

func (s flakyStore) ConsumeOnboardingState(ctx context.Context, st string, now time.Time) (core.OnboardingState, bool, error) {
	got, ok, err := s.StateStore.ConsumeOnboardingState(ctx, st, s.skewed(now))
	s.f.record([]any{"consume", st, got})
	return got, ok, err
}

func (s flakyStore) PeekOnboardingState(ctx context.Context, st string, now time.Time) (core.OnboardingState, bool, error) {
	return s.StateStore.PeekOnboardingState(ctx, st, s.skewed(now))
}

type opts struct {
	disabled    []string
	skipOnboard bool
	renamedA    bool // service-a's name now belongs to a repository with another ID
}

// env is one scenario: fresh adapters, a fresh recorder and a cold installation cache, because
// the flows in docs/flows assume both. Exchange and onboarding handlers share the adapters.
type env struct {
	t             *testing.T
	rec           *trace.Recorder
	gh            *fakegh.Server
	iss           *oidc.Issuer
	custody       *custodyfake.Custody
	store         *storemem.Store
	secrets       *secretsmem.Secrets
	audit         *auditmem.Audit
	f             *faults
	cfg           *config.Config
	bundle        *policy.Bundle
	exch          *httptest.Server
	onb           *httptest.Server
	agent         *httptest.Server
	agentSub      string // identity the agent's token carries
	appIDs        map[string]int64
	hookSec       map[string][]byte
	slugs         map[string]string
	clientSecrets [][]byte
	nextApp       int64
	mu            sync.Mutex
	bodies        []respBody
	oidcToks      []string
}

var (
	allMu   sync.Mutex
	allEnvs []*env
)

func newEnv(t *testing.T, o opts) *env {
	t.Helper()
	key, _ := sharedKey(t)
	bp, sha := buildBundle(t)
	e := &env{
		t: t, rec: &trace.Recorder{}, gh: fakegh.New(t), iss: oidc.NewIssuer(t), custody: custodyfake.New(),
		store: storemem.NewStore(), secrets: secretsmem.NewSecrets(), audit: auditmem.NewAudit(), f: &faults{},
		appIDs: map[string]int64{}, hookSec: map[string][]byte{}, slugs: map[string]string{}, nextApp: 100,
	}
	e.exch = httptest.NewUnstartedServer(nil)
	e.onb = httptest.NewUnstartedServer(nil)

	tmpl, err := os.ReadFile(filepath.Join("testdata", "deploy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	disabled := "[" + strings.Join(o.disabled, ", ") + "]"
	cfgText := strings.NewReplacer("@PUBLIC@", "http://"+e.onb.Listener.Addr().String(), "@GH@", e.gh.URL,
		"@ISS@", e.iss.URL, "@JWKS@", e.iss.JWKSURL, "@DISABLED@", disabled, "@BUNDLE@", bp, "@SHA@", sha).Replace(string(tmpl))
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	bundles, err := app.LoadBundles(cfg)
	if err != nil {
		t.Fatalf("bundles: %v", err)
	}
	e.cfg, e.bundle = cfg, bundles.ByOwner[ownerID]

	verifier := idgithub.NewVerifier(idgithub.VerifierOptions{
		Issuer: cfg.OIDCIssuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL,
	})
	ad := app.Adapters{
		Verifier: trace.WrapVerifier(verifier, e.rec),
		// The agent's cloud identity is not a port the flows draw, so it is not traced.
		Agent:   agentid.NewFake(verifier),
		Custody: trace.WrapCustody(flakyCustody{e.custody, e.f}, e.rec),
		Store:   trace.WrapStore(flakyStore{e.store, e.f}, e.rec),
		Audit:   trace.WrapAudit(e.audit, e.rec),
		SCM:     trace.WrapSCM(scmgithub.New(e.gh.URL, nil), e.rec),
		Secrets: trace.WrapSecrets(e.secrets, e.rec),
		Slots:   e.custody,
	}
	exchCfg, onbCfg := *cfg, *cfg
	exchCfg.Mode, onbCfg.Mode = "exchange", "onboarding"
	e.exch.Config.Handler = app.Build(&exchCfg, bundles, ad, "e2e")
	e.onb.Config.Handler = app.Build(&onbCfg, bundles, ad, "e2e")
	e.exch.Start()
	e.onb.Start()
	t.Cleanup(e.exch.Close)
	t.Cleanup(e.onb.Close)

	// The agent shares the broker's custody and secret store, as it does in the owner's cloud, and
	// reaches GitHub with the same traced client.
	e.agentSub = agentSA
	e.agent = httptest.NewServer(agent.New(agent.Deps{
		Config: agent.Config{OwnerID: ownerID, BrokerURL: e.onb.URL},
		Token: func(context.Context) (string, error) {
			return e.tok(map[string]any{"sub": e.agentSub, "repository_id": "1"}, nil), nil
		},
		SCM: ad.SCM, Custody: ad.Custody, Secrets: ad.Secrets,
	}))
	t.Cleanup(e.agent.Close)

	repos := []core.Repo{
		{ID: repoA, OwnerID: ownerID, Name: "service-a", FullName: "leniva-ab/service-a"},
		{ID: repoB, OwnerID: ownerID, Name: "service-b", FullName: "leniva-ab/service-b"},
		{ID: repoApp, OwnerID: ownerID, Name: "platform-app", FullName: "leniva-ab/platform-app"},
		{ID: repoOrg, OwnerID: ownerID, Name: "org-config", FullName: "leniva-ab/org-config"},
		{ID: repoNew, OwnerID: ownerID, Name: "new-repo", FullName: "leniva-ab/new-repo"},
		{ID: repoFull, OwnerID: ownerID, Name: "old-repo", FullName: "leniva-ab/old-repo"},
		{ID: repoMan, OwnerID: ownerID, Name: "platform-manifest", FullName: "leniva-ab/platform-manifest"},
		{ID: repoFor, OwnerID: otherOwner, Name: "secret-repo", FullName: "other-org/secret-repo"},
	}
	if o.renamedA {
		repos[0] = core.Repo{ID: 3999999, OwnerID: ownerID, Name: "service-a", FullName: "leniva-ab/service-a"}
	}
	e.gh.SetRepoEmpty("leniva-ab/new-repo", true)
	for _, role := range policy.Roles {
		e.nextApp++
		id := e.nextApp
		e.appIDs[role] = id
		e.slugs[role] = "leniva-ab-" + role
		e.gh.TrustAppKey(id, &key.PublicKey)
		e.gh.AddInstallation(id, 9000+id, ownerID)
		for _, r := range repos {
			e.gh.AddRepo(9000+id, r)
		}
	}
	for _, role := range policy.Roles {
		// The installer App is created by hand and has no manifest flow.
		if o.skipOnboard || role == "installer" || slices.Contains(o.disabled, role) {
			continue
		}
		if res := e.onboard(role, nil); res.status != 200 {
			t.Fatalf("onboard %s: %d %s", role, res.status, res.raw)
		}
	}
	e.rec.Reset()
	allMu.Lock()
	allEnvs = append(allEnvs, e)
	allMu.Unlock()
	return e
}

type respBody struct {
	raw       []byte
	delivered bool
}

type res struct {
	status  int
	reason  string
	auditID string
	raw     []byte
	hdr     http.Header
}

func (e *env) do(method, url string, hdr map[string]string, body []byte) res {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	// A 200 from the token endpoint carries the token to its owner on purpose.
	delivers := method == "POST" && strings.HasSuffix(url, "/v1/tokens") && resp.StatusCode == 200
	e.mu.Lock()
	e.bodies = append(e.bodies, respBody{raw, delivers})
	e.mu.Unlock()
	r := res{status: resp.StatusCode, raw: raw, hdr: resp.Header}
	var env struct {
		Reason  string `json:"reason"`
		AuditID string `json:"audit_id"`
	}
	if json.Unmarshal(raw, &env) == nil {
		r.reason, r.auditID = env.Reason, env.AuditID
	}
	return r
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// tok signs an OIDC token whose claims are base overridden by over; a nil value drops the claim.
func (e *env) tok(base, over map[string]any) string { return e.tokWith(e.iss, base, over) }

func (e *env) tokWith(signer *oidc.Issuer, base, over map[string]any) string {
	now := time.Now().Unix()
	c := map[string]any{
		"iss": e.iss.URL, "aud": audience, "jti": randHex(8), "iat": now, "nbf": now - 5, "exp": now + 300,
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
	s := signer.Sign(c)
	e.mu.Lock()
	e.oidcToks = append(e.oidcToks, s)
	e.mu.Unlock()
	return s
}

func releaseClaims() map[string]any {
	return map[string]any{
		"repository": "leniva-ab/service-a", "repository_id": strconv.FormatInt(repoA, 10), "ref": "refs/heads/main",
		"ref_protected": "true", "job_workflow_ref": wfRelease, "event_name": "push", "environment": "production-release",
	}
}

func readerClaims() map[string]any {
	return map[string]any{
		"repository": "leniva-ab/service-a", "repository_id": strconv.FormatInt(repoA, 10), "ref": "refs/heads/main",
		"ref_protected": "false", "event_name": "push",
	}
}

func governanceClaims(wf string) map[string]any {
	return map[string]any{
		"repository": "leniva-ab/service-a", "repository_id": strconv.FormatInt(repoA, 10), "ref": "refs/pull/7/merge",
		"ref_protected": "false", "event_name": "pull_request", "job_workflow_ref": wf,
	}
}

func seedClaims(wf string) map[string]any {
	return map[string]any{
		"repository": "leniva-ab/org-config", "repository_id": strconv.FormatInt(repoOrg, 10), "ref": "refs/heads/main",
		"ref_protected": "true", "event_name": "push", "environment": "org-apply", "job_workflow_ref": wf,
	}
}

const seedWF = "leniva-ab/repo-templates/.github/workflows/seed.yml@refs/heads/main"

func (e *env) exchange(token, role string, repos []string, perms map[string]string) res {
	e.t.Helper()
	body := map[string]any{"role": role}
	if repos != nil {
		body["repositories"] = repos
	}
	if perms != nil {
		body["permissions"] = perms
	}
	b, _ := json.Marshal(body)
	return e.do("POST", e.exch.URL+"/v1/tokens", map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}, b)
}

func (e *env) exchangeClaims(base, over map[string]any, role string, repos []string, perms map[string]string) res {
	e.t.Helper()
	return e.exchange(e.tok(base, over), role, repos, perms)
}

func (e *env) conversion(role string) core.Conversion {
	_, pemBytes := sharedKey(e.t)
	manifest := e.bundle.Manifests[role]
	c := core.Conversion{
		AppID: e.appIDs[role], OwnerID: ownerID, OwnerLogin: "leniva-ab", Slug: e.slugs[role], ClientID: "Iv1." + randHex(6),
		PEM: append([]byte(nil), pemBytes...), WebhookSecret: []byte(randHex(24)), ClientSecret: []byte(randHex(20)),
		Permissions: manifest.DefaultPermissions, Events: manifest.DefaultEvents,
	}
	e.mu.Lock()
	e.clientSecrets = append(e.clientSecrets, c.ClientSecret)
	e.mu.Unlock()
	return c
}

// onboard runs the real onboarding flow for role: start, page, then the browser's redirect from
// GitHub to the agent, which claims, converts, imports and reports. It returns the agent's answer.
func (e *env) onboard(role string, mutate func(*core.Conversion)) res {
	e.t.Helper()
	conv := e.conversion(role)
	secret := conv.WebhookSecret
	if mutate != nil {
		mutate(&conv)
	}
	code := "code-" + randHex(8)
	e.gh.SetConversion(code, conv)

	state, start := e.start(role)
	if start.status != 200 {
		return start
	}
	page := e.do("GET", e.onb.URL+"/v1/apps/onboarding/"+state, nil, nil)
	if page.status != 200 || !bytes.Contains(page.raw, []byte(`name="manifest"`)) || page.hdr.Get("Content-Security-Policy") == "" {
		e.t.Fatalf("onboarding page: %d %s", page.status, page.raw)
	}
	if policy.WebhookRole(role) {
		e.hookSec[role] = secret
	}
	return e.agentCallback(code, state)
}

// start posts the onboarding start of the policy repository's workflow and returns the state.
func (e *env) start(role string) (string, res) {
	e.t.Helper()
	tok := e.tok(map[string]any{
		"repository_id": strconv.FormatInt(policyRepo, 10), "repository": "leniva-ab/identity-broker-policy",
		"job_workflow_ref": wfOnboard, "ref_protected": "true", "environment": "onboarding", "ref": "refs/heads/main", "event_name": "workflow_dispatch",
	}, nil)
	body, _ := json.Marshal(map[string]any{"role": role})
	r := e.do("POST", e.onb.URL+"/v1/apps/onboarding", map[string]string{"Authorization": "Bearer " + tok}, body)
	if r.status != 200 {
		return "", r
	}
	var u struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(r.raw, &u); err != nil || u.URL == "" {
		e.t.Fatalf("start body: %s", r.raw)
	}
	// The installer's URL is the agent's import page, with the state in its query.
	if pu, err := url.Parse(u.URL); err == nil && pu.Query().Get("state") != "" {
		return pu.Query().Get("state"), r
	}
	return u.URL[strings.LastIndex(u.URL, "/")+1:], r
}

// agentCallback is GitHub redirecting the admin's browser to the agent.
func (e *env) agentCallback(code, state string) res {
	e.t.Helper()
	return e.do("GET", e.agent.URL+"/callback?code="+code+"&state="+state, nil, nil)
}

// agentCall posts to the broker's agent API with a token that carries sub.
func (e *env) agentCall(sub, path string, body any) res {
	e.t.Helper()
	b, _ := json.Marshal(body)
	tok := e.tok(map[string]any{"sub": sub, "repository_id": "1"}, nil)
	return e.do("POST", e.onb.URL+path, map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}, b)
}

// startOnly starts an onboarding and returns its state, without visiting the page.
func (e *env) startOnly(role string) (state string) {
	e.t.Helper()
	state, r := e.start(role)
	if r.status != 200 {
		e.t.Fatalf("start: %d %s", r.status, r.raw)
	}
	return state
}

type hook struct {
	event, delivery string
	secret          []byte
	badSig, noSig   bool
	appID           int64
}

func (e *env) hook(role string, h hook, payload map[string]any) res {
	e.t.Helper()
	body, _ := json.Marshal(payload)
	secret := h.secret
	if secret == nil {
		secret = e.hookSec[role]
	}
	appID := h.appID
	if appID == 0 {
		appID = e.appIDs[role]
	}
	if h.delivery == "" {
		h.delivery = "d-" + randHex(6)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	hdr := map[string]string{
		"X-GitHub-Event": h.event, "X-GitHub-Delivery": h.delivery,
		"X-GitHub-Hook-Installation-Target-ID": strconv.FormatInt(appID, 10), "Content-Type": "application/json",
	}
	if !h.noSig {
		hdr["X-Hub-Signature-256"] = sig
	}
	if h.badSig {
		hdr["X-Hub-Signature-256"] = "sha256=" + strings.Repeat("0", 64)
	}
	return e.do("POST", e.exch.URL+"/v1/webhooks/github", hdr, body)
}

func installation() map[string]any {
	return map[string]any{"id": 1, "account": map[string]any{"id": ownerID}}
}

func prPayload(action string, sha string) map[string]any {
	return map[string]any{
		"action": action, "installation": installation(),
		"repository":   map[string]any{"id": repoA, "full_name": "leniva-ab/service-a"},
		"pull_request": map[string]any{"number": 7, "draft": false, "head": map[string]any{"sha": sha}},
	}
}

const (
	goModBump = "@@ -5,7 +5,7 @@ go 1.22\n \n require (\n-\tgithub.com/x/y v1.2.3\n+\tgithub.com/x/y v1.2.4\n )\n"
	goSumOK   = "@@ -1,2 +1,4 @@\n github.com/x/y v1.2.2 h1:abc=\n-github.com/x/y v1.2.3 h1:abc=\n-github.com/x/y v1.2.3/go.mod h1:abc=\n+github.com/x/y v1.2.4 h1:abc=\n+github.com/x/y v1.2.4/go.mod h1:abc=\n"
	pkgMajor  = "@@ -3,7 +3,7 @@\n   \"dependencies\": {\n-    \"left-pad\": \"^1.2.3\",\n+    \"left-pad\": \"^2.0.0\",\n"
)

// dependabotPR stores the pull request the fake GitHub serves; mut can change it.
func (e *env) dependabotPR(mut func(*core.PullRequest, *[]core.PRFile, *[]int64)) {
	pr := core.PullRequest{Number: 7, NodeID: "PR_node_7", HeadSHA: headSHA, State: "open", HeadRef: "dependabot/go_modules/x",
		BaseRef: "main", AuthorLogin: "dependabot[bot]", AuthorID: botID, AuthorType: "Bot"}
	files := []core.PRFile{{Filename: "go.mod", Status: "modified", Patch: goModBump}, {Filename: "go.sum", Status: "modified", Patch: goSumOK}}
	authors := []int64{botID, botID}
	if mut != nil {
		mut(&pr, &files, &authors)
	}
	e.gh.AddPR("leniva-ab/service-a", pr, files, authors)
}

const (
	gateRepo  = "leniva-ab/platform-app"
	gateSHA   = "2222222222222222222222222222222222222222"
	gateRun   = int64(55)
	gateSuite = int64(900)
)

func (e *env) gateSetup(environment string, protected bool, checks []core.CheckRun) {
	e.gh.SetDeployment(gateRepo, core.Deployment{ID: 77, Ref: "main", SHA: gateSHA, Environment: environment})
	e.gh.SetBranch(gateRepo, "main", gateSHA)
	if protected {
		e.gh.SetRules(gateRepo, "main", []string{"deletion", "non_fast_forward"})
	}
	e.gh.SetRun(gateRepo, gateRun, gateSuite)
	if checks == nil {
		checks = []core.CheckRun{
			{Name: "ci", Status: "completed", Conclusion: "success", AppID: 1, CheckSuiteID: 901},
			{Name: "gate", Status: "in_progress", AppID: 2, CheckSuiteID: gateSuite},
		}
	}
	e.gh.SetCheckRuns(gateRepo, gateSHA, checks)
}

func (e *env) gateHook(environment string) res {
	return e.hook("deploy-gate", hook{event: "deployment_protection_rule"}, map[string]any{
		"action": "requested", "environment": environment, "installation": installation(),
		"deployment_callback_url": fmt.Sprintf("%s/repos/%s/actions/runs/%d/deployment_protection_rule", e.gh.URL, gateRepo, gateRun),
		"deployment":              map[string]any{"id": 77},
		"repository":              map[string]any{"id": repoApp, "full_name": gateRepo},
	})
}

func (e *env) rulesetHook(action string) res {
	return e.hook("org-admin", hook{event: "repository_ruleset"}, map[string]any{
		"action": action, "installation": installation(), "repository_ruleset": map[string]any{"id": 5},
		"repository": map[string]any{"id": repoA, "full_name": "leniva-ab/service-a"},
	})
}

// revoke is what the consumer action's post step does.
func (e *env) revoke(token string) int {
	return e.do("DELETE", e.gh.URL+"/installation/token", map[string]string{"Authorization": "Bearer " + token}, nil).status
}

func (e *env) auditByID(id string) (core.AuditRecord, bool) {
	for _, r := range e.audit.Records() {
		if r.ID == id {
			return r, true
		}
	}
	return core.AuditRecord{}, false
}

func (e *env) auditWhere(f func(core.AuditRecord) bool) []core.AuditRecord {
	var out []core.AuditRecord
	for _, r := range e.audit.Records() {
		if f(r) {
			out = append(out, r)
		}
	}
	return out
}

func (e *env) ghRequests(method, substr string) []fakegh.Request {
	var out []fakegh.Request
	for _, r := range e.gh.Requests() {
		if r.Method == method && strings.Contains(r.Path, substr) {
			out = append(out, r)
		}
	}
	return out
}

// minted lists the tokens issued for a job or a webhook step: those minted for repository IDs.
// The adapter also mints a metadata-only token to list an installation's repositories.
func (e *env) minted() []string {
	e.t.Helper()
	toks := e.gh.IssuedTokens()
	reqs := e.ghRequests("POST", "/access_tokens")
	if len(toks) != len(reqs) {
		e.t.Fatalf("%d tokens but %d mint requests", len(toks), len(reqs))
	}
	var out []string
	for i, r := range reqs {
		if m, ok := r.Body.(map[string]any); ok && m["repository_ids"] != nil {
			out = append(out, toks[i])
		}
	}
	return out
}
