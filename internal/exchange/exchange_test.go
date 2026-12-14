package exchange_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/fake"
	"github.com/leniva-ab/identity-broker/internal/exchange"
	idgh "github.com/leniva-ab/identity-broker/internal/identity/github"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
	scmgh "github.com/leniva-ab/identity-broker/internal/scm/github"
	store "github.com/leniva-ab/identity-broker/internal/store/memory"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

const (
	audience = "ibroker.test"
	ownerID  = int64(9000001)
	foreign  = int64(777)
)

// The fake GitHub checks App JWTs against the wall clock, so the fixture starts there.
var epoch = time.Now().Truncate(time.Second)

var testRoles = []string{"release", "reader", "pr-author", "governance", "org-admin"}

var (
	keyMu sync.Mutex
	keys  = map[int]*rsa.PrivateKey{}
)

// appKey generates each role's key once per run; RSA generation dominates test time.
func appKey(t *testing.T, i int) *rsa.PrivateKey {
	keyMu.Lock()
	defer keyMu.Unlock()
	if k, ok := keys[i]; ok {
		return k
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys[i] = k
	return k
}

type flakyStore struct {
	core.StateStore
	reserveErr, getErr error
}

func (s *flakyStore) Reserve(ctx context.Context, kind, key string, exp time.Time) (bool, error) {
	if s.reserveErr != nil {
		return false, s.reserveErr
	}
	return s.StateStore.Reserve(ctx, kind, key, exp)
}

func (s *flakyStore) GetRegistration(ctx context.Context, o int64, role string) (core.Registration, bool, error) {
	if s.getErr != nil {
		return core.Registration{}, false, s.getErr
	}
	return s.StateStore.GetRegistration(ctx, o, role)
}

type fx struct {
	t       *testing.T
	now     time.Time
	iss     *oidc.Issuer
	gh      *fakegh.Server
	kc      *fake.Custody
	st      *store.Store
	fst     *flakyStore
	au      *memory.Audit
	bundle  *policy.Bundle
	cfg     *config.Config
	svc     *exchange.Service
	seq     atomic.Int64
	insts   map[string]int64
	keyRefs map[int64]string
	logBuf  *bytes.Buffer
}

func newFx(t *testing.T) *fx {
	t.Helper()
	f := &fx{t: t, now: epoch, insts: map[string]int64{}, keyRefs: map[int64]string{}}
	f.iss = oidc.NewIssuer(t)
	f.gh = fakegh.New(t)
	f.kc = fake.New()
	f.st = store.NewStoreWithClock(func() time.Time { return f.now })
	f.fst = &flakyStore{StateStore: f.st}
	f.au = memory.NewAudit()
	b, err := policy.LoadDir("../policy/testdata/valid")
	if err != nil {
		t.Fatal(err)
	}
	b.SHA256 = strings.Repeat("ab", 32)
	f.bundle = b
	f.cfg = &config.Config{Audience: audience, Owners: []config.OwnerConfig{{OwnerID: ownerID, Login: "leniva-ab"}}}

	ctx := context.Background()
	for i, role := range testRoles {
		appID, inst := int64(100+i), int64(9100+i)
		priv := appKey(t, i)
		der, _ := x509.MarshalPKCS8PrivateKey(priv)
		ref := config.KeyRef(ownerID, role)
		f.kc.Create(ref)
		if err := f.kc.Import(ctx, ref, der); err != nil {
			t.Fatal(err)
		}
		f.gh.TrustAppKey(appID, &priv.PublicKey)
		f.gh.AddInstallation(appID, inst, ownerID)
		f.insts[role] = inst
		f.keyRefs[appID] = ref
		for _, r := range []core.Repo{
			{ID: 3000001, OwnerID: ownerID, Name: "service-a", FullName: "leniva-ab/service-a"},
			{ID: 3000002, OwnerID: ownerID, Name: "service-b", FullName: "leniva-ab/service-b"},
			{ID: 2000002, OwnerID: ownerID, Name: "platform-app", FullName: "leniva-ab/platform-app"},
			{ID: 2000001, OwnerID: ownerID, Name: "org-config", FullName: "leniva-ab/org-config"},
			{ID: 4000001, OwnerID: ownerID, Name: "empty-repo", FullName: "leniva-ab/empty-repo"},
			{ID: 8000001, OwnerID: foreign, Name: "foreign-repo", FullName: "other/foreign-repo"},
		} {
			f.gh.AddRepo(inst, r)
		}
		if err := f.st.PutRegistration(ctx, core.Registration{
			OwnerID: ownerID, Role: role, AppID: appID, KeyRef: ref, Status: "registered",
		}); err != nil {
			t.Fatal(err)
		}
	}
	f.build()
	return f
}

// clockSCM re-signs an App JWT the fake would reject only because the test clock moved on.
type clockSCM struct {
	core.SCM
	f *fx
}

func (c clockSCM) fresh(ctx context.Context, jwt string) string {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return jwt
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwt
	}
	var cl struct {
		Iss      string
		Iat, Exp int64
	}
	if json.Unmarshal(raw, &cl) != nil {
		return jwt
	}
	if n := time.Now().Unix(); cl.Iat <= n && n <= cl.Exp {
		return jwt
	}
	app, _ := strconv.ParseInt(cl.Iss, 10, 64)
	fresh, err := core.BuildAppJWT(ctx, c.f.kc, c.f.keyRefs[app], app, time.Now())
	if err != nil {
		return jwt
	}
	return fresh
}

func (c clockSCM) FindInstallation(ctx context.Context, jwt string, o int64) (int64, error) {
	return c.SCM.FindInstallation(ctx, c.fresh(ctx, jwt), o)
}

func (c clockSCM) InstallationRepos(ctx context.Context, jwt string, id int64) ([]core.Repo, error) {
	return c.SCM.InstallationRepos(ctx, c.fresh(ctx, jwt), id)
}

func (c clockSCM) FindEnterpriseInstallation(ctx context.Context, jwt, enterprise string) (int64, error) {
	return c.SCM.FindEnterpriseInstallation(ctx, c.fresh(ctx, jwt), enterprise)
}

func (c clockSCM) MintEnterpriseToken(ctx context.Context, jwt string, id int64, p core.Permissions) (core.Token, error) {
	return c.SCM.MintEnterpriseToken(ctx, c.fresh(ctx, jwt), id, p)
}

func (c clockSCM) MintToken(ctx context.Context, jwt string, id int64, ids []int64, p core.Permissions) (core.Token, error) {
	return c.SCM.MintToken(ctx, c.fresh(ctx, jwt), id, ids, p)
}

func (f *fx) scm() core.SCM {
	return clockSCM{SCM: scmgh.New(f.gh.URL, http.DefaultClient), f: f}
}

func (f *fx) build() {
	v := idgh.NewVerifier(idgh.VerifierOptions{
		Issuer: f.iss.URL, Audience: audience, JWKSURL: f.iss.JWKSURL,
		HTTPClient: http.DefaultClient, Now: func() time.Time { return f.now },
	})
	var lg *slog.Logger
	if f.logBuf != nil {
		lg = oplog.New(f.logBuf)
	}
	f.svc = exchange.New(exchange.Deps{
		Logger: lg, Verifier: v, Bundles: map[int64]*policy.Bundle{ownerID: f.bundle}, Config: f.cfg,
		Custody: f.kc, Store: f.fst, Audit: f.au, SCM: f.scm(),
		Now: func() time.Time { return f.now },
		NewID: func() string {
			return "audit-" + strconv.FormatInt(f.seq.Add(1), 10)
		},
	})
}

var jtiSeq int

func (f *fx) claims(role string, mut func(map[string]any)) map[string]any {
	jtiSeq++
	c := map[string]any{
		"iss": f.iss.URL, "aud": audience,
		"exp": f.now.Add(5 * time.Minute).Unix(), "nbf": f.now.Unix(), "iat": f.now.Unix(),
		"jti": "jti-" + strconv.Itoa(jtiSeq), "repository": "leniva-ab/service-a",
		"repository_id": "3000001", "repository_owner_id": strconv.FormatInt(ownerID, 10),
		"ref": "refs/heads/main", "ref_protected": "true", "event_name": "push",
		"runner_environment": "github-hosted", "sha": "def456", "run_id": "789",
		"run_attempt": "1", "actor": "octo", "actor_id": "42", "workflow_ref": "leniva-ab/service-a/.github/workflows/ci.yml@refs/heads/main",
		"job_workflow_sha": "abc123",
	}
	switch role {
	case "release":
		c["job_workflow_ref"] = "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main"
		c["environment"] = "production-release"
	case "reader":
		c["job_workflow_ref"] = "leniva-ab/service-a/.github/workflows/ci.yml@refs/heads/main"
	case "pr-author":
		c["repository_id"] = "1000001"
		c["job_workflow_ref"] = "leniva-ab/identity-broker-policy/.github/workflows/pr-author.yml@refs/heads/main"
	case "governance":
		c["ref"] = "refs/pull/7/merge"
		c["ref_protected"] = "false"
		c["event_name"] = "pull_request"
		c["job_workflow_ref"] = "leniva-ab/shared-workflows/.github/workflows/pr-policy.yml@refs/heads/main"
	case "installer":
		c["repository_id"] = "2000001"
		c["job_workflow_ref"] = "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
		c["environment"] = "org-config"
	case "org-admin":
		c["repository_id"] = "2000001"
		c["job_workflow_ref"] = "leniva-ab/repo-templates/.github/workflows/seed.yml@refs/heads/main"
		c["environment"] = "org-apply"
	}
	if mut != nil {
		mut(c)
	}
	return c
}

func (f *fx) token(role string, mut func(map[string]any)) string {
	return f.iss.Sign(f.claims(role, mut))
}

func (f *fx) exch(role string, mut func(map[string]any), req core.TokenRequest) (core.TokenResult, *core.BrokerError, string) {
	raw := f.token(role, mut)
	req.Role = role
	res, err := f.svc.Exchange(context.Background(), raw, req)
	return res, err, raw
}

// mintRequests counts repository-scoped mint requests; the SCM adapter's own metadata
// listing token has no repository IDs and is not the broker's.
func (f *fx) mintRequests() int {
	n := 0
	for _, r := range f.gh.Requests() {
		body, _ := r.Body.(map[string]any)
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/access_tokens") && body["repository_ids"] != nil {
			n++
		}
	}
	return n
}

func (f *fx) lastToken() string {
	toks := f.gh.IssuedTokens()
	return toks[len(toks)-1]
}

func repoIDs(ids ...int64) []int64 { return ids }

func TestExchange(t *testing.T) {
	boom := errors.New("boom")
	type row struct {
		id      string
		name    string
		role    string
		setup   func(*fx)
		mut     func(map[string]any)
		token   func(*fx) string
		req     core.TokenRequest
		status  int
		reason  core.Reason
		matcher string
		mintIDs []int64
		mintP   core.Permissions
		mints   int
		names   []string
		check   func(*testing.T, *fx)
	}
	rows := []row{
		{id: "A-14", name: "release default same-repository", role: "release", status: 200,
			mintIDs: repoIDs(3000001), mintP: core.Permissions{"contents": "write"}, names: []string{"service-a"}},
		{id: "A-01", name: "unknown signing key", role: "release", status: 401, reason: core.ReasonOIDCInvalid,
			token: func(f *fx) string {
				other := oidc.NewIssuer(t)
				return other.Sign(f.claims("release", nil))
			}},
		{id: "A-02", name: "wrong audience", role: "release", status: 401, reason: core.ReasonOIDCInvalid,
			mut: func(c map[string]any) { c["aud"] = "other" }},
		{id: "A-02", name: "wrong issuer", role: "release", status: 401, reason: core.ReasonOIDCInvalid,
			mut: func(c map[string]any) { c["iss"] = "https://evil.example" }},
		{id: "A-02", name: "expired", role: "release", status: 401, reason: core.ReasonOIDCExpired,
			mut: func(c map[string]any) { c["exp"] = epoch.Add(-time.Second).Unix() }},
		{id: "A-02", name: "iat too old", role: "release", status: 401, reason: core.ReasonOIDCExpired,
			mut: func(c map[string]any) { c["iat"] = epoch.Add(-5*time.Minute - time.Second).Unix() }},
		{id: "A-03", name: "owner not configured", role: "release", status: 403, reason: core.ReasonOwnerNotTrusted,
			mut: func(c map[string]any) { c["repository_owner_id"] = "111" }},
		{id: "A-03", name: "bundle without config owner", role: "release", status: 403, reason: core.ReasonOwnerNotTrusted,
			setup: func(f *fx) { f.cfg.Owners = nil }},
		{id: "A-03", name: "config owner without bundle", role: "release", status: 403, reason: core.ReasonOwnerNotTrusted,
			setup: func(f *fx) {
				f.cfg.Owners = append(f.cfg.Owners, config.OwnerConfig{OwnerID: 111})
			},
			mut: func(c map[string]any) { c["repository_owner_id"] = "111" }},
		{id: "A-05", name: "unprotected ref", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "protected_ref",
			mut: func(c map[string]any) { c["ref_protected"] = "false" }},
		{id: "A-05", name: "feature branch", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "ref",
			mut: func(c map[string]any) { c["ref"] = "refs/heads/feature/x" }},
		{id: "A-06", name: "wrong reusable workflow", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "job_workflow_ref",
			mut: func(c map[string]any) {
				c["job_workflow_ref"] = "leniva-ab/service-a/.github/workflows/release-tag.yml@refs/heads/main"
			}},
		{id: "A-07", name: "permission above rule", role: "release", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Permissions: core.Permissions{"contents": "admin"}}},
		{id: "A-07", name: "permission not in rule", role: "release", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Permissions: core.Permissions{"issues": "read"}}},
		{id: "A-07", name: "rule above manifest", role: "release", status: 403, reason: core.ReasonScopeExceedsPolicy,
			setup: func(f *fx) {
				m := f.bundle.Manifests["release"]
				m.DefaultPermissions = core.Permissions{"contents": "read"}
				f.bundle.Manifests["release"] = m
			}},
		{id: "A-07", name: "narrower permission allowed", role: "reader", status: 200,
			req:     core.TokenRequest{Permissions: core.Permissions{"contents": "read"}},
			mintIDs: repoIDs(3000001), mintP: core.Permissions{"contents": "read"}, names: []string{"service-a"}},
		{id: "A-08", name: "same-repository asks other repo", role: "release", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Repositories: []string{"service-b"}}},
		{id: "A-08", name: "listed target outside list", role: "pr-author", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Repositories: []string{"service-a"}}},
		{id: "A-08", name: "listed default all listed", role: "pr-author", status: 200,
			mintIDs: repoIDs(2000002), names: []string{"platform-app"},
			mintP: core.Permissions{"contents": "write", "pull_requests": "write", "workflows": "write"}},
		{id: "A-09", name: "renamed repo with new id", role: "pr-author", status: 403, reason: core.ReasonScopeExceedsPolicy,
			setup: func(f *fx) {
				inst := f.insts["pr-author"]
				f.gh.AddRepo(inst, core.Repo{ID: 2000009, OwnerID: ownerID, Name: "platform-app-new", FullName: "leniva-ab/platform-app-new"})
			},
			req: core.TokenRequest{Repositories: []string{"platform-app-new"}}},
		{id: "A-09", name: "rule id absent from installation", role: "pr-author", status: 403, reason: core.ReasonScopeExceedsPolicy,
			setup: func(f *fx) { f.bundle.Policies["pr-author"].Rules[0].Targets.Repositories[0].ID = 2000777 },
			req:   core.TokenRequest{Repositories: []string{"platform-app"}}},
		{id: "A-09", name: "rule id absent, default scope", role: "pr-author", status: 403, reason: core.ReasonScopeExceedsPolicy,
			setup: func(f *fx) { f.bundle.Policies["pr-author"].Rules[0].Targets.Repositories[0].ID = 2000777 }},
		{id: "A-10", name: "pull_request_target not listed", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "event_name",
			mut: func(c map[string]any) { c["event_name"] = "pull_request_target" }},
		{id: "A-11", name: "kms unavailable", role: "release", status: 503, reason: core.ReasonKMSUnavailable,
			setup: func(f *fx) {
				_ = f.st.PutRegistration(context.Background(), core.Registration{OwnerID: ownerID, Role: "release", AppID: 100, KeyRef: "missing", Status: "registered"})
			}},
		{id: "A-11", name: "scm unavailable on installation", role: "release", status: 503, reason: core.ReasonSCMUnavailable,
			setup: func(f *fx) { f.gh.FailNext("/app/installations", 500) }},
		{id: "A-11", name: "scm unavailable on repo listing", role: "release", status: 503, reason: core.ReasonSCMUnavailable,
			setup: func(f *fx) {
				f.gh.FailNext("/app/installations/"+strconv.FormatInt(f.insts["release"], 10)+"/access_tokens", 500)
			}},
		{id: "A-11", name: "store unavailable on reserve", role: "release", status: 503, reason: core.ReasonStoreUnavailable,
			setup: func(f *fx) { f.fst.reserveErr = core.ErrUnavailable }},
		{id: "A-11", name: "store unavailable on registration", role: "release", status: 503, reason: core.ReasonStoreUnavailable,
			setup: func(f *fx) { f.fst.getErr = boom }},
		{id: "A-17", name: "other owner repository", role: "reader", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Repositories: []string{"foreign-repo"}}},
		{id: "A-17", name: "unknown repository name", role: "reader", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Repositories: []string{"nope"}}},
		{id: "A-20", name: "disabled role", role: "release", status: 400, reason: core.ReasonRoleDisabled,
			setup: func(f *fx) { f.cfg.DisabledRoles = []string{"release"} }},
		{id: "A-32", name: "governance default", role: "governance", status: 200,
			mintIDs: repoIDs(3000001), names: []string{"service-a"},
			mintP: core.Permissions{"checks": "write", "statuses": "write", "contents": "read", "pull_requests": "read"}},
		{id: "A-32", name: "governance wrong workflow ref", role: "governance", status: 403, reason: core.ReasonNoMatchingRule, matcher: "job_workflow_ref",
			mut: func(c map[string]any) {
				c["job_workflow_ref"] = "leniva-ab/shared-workflows/.github/workflows/pr-policy.yml@refs/heads/feature"
			}},
		{id: "A-32", name: "governance other workflow", role: "governance", status: 403, reason: core.ReasonNoMatchingRule, matcher: "job_workflow_ref",
			mut: func(c map[string]any) {
				c["job_workflow_ref"] = "leniva-ab/shared-workflows/.github/workflows/other.yml@refs/heads/main"
			}},
		{id: "A-32", name: "governance other repository", role: "governance", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Repositories: []string{"service-b"}}},
		{id: "A-33", name: "seed empty repository", role: "org-admin", status: 200,
			setup:   func(f *fx) { f.gh.SetRepoEmpty("leniva-ab/empty-repo", true) },
			req:     core.TokenRequest{Repositories: []string{"empty-repo"}},
			mintIDs: repoIDs(4000001), names: []string{"empty-repo"},
			mintP: core.Permissions{"contents": "write", "workflows": "write"}},
		{id: "A-33", name: "seed repository with commits", role: "org-admin", status: 403, reason: core.ReasonScopeExceedsPolicy, mints: 1,
			check: func(t *testing.T, f *fx) {
				if f.gh.TokenValid(f.lastToken()) {
					t.Fatal("probe token not revoked")
				}
			},
			setup: func(f *fx) { f.gh.SetRepoEmpty("leniva-ab/empty-repo", false) },
			req:   core.TokenRequest{Repositories: []string{"empty-repo"}}},
		{id: "A-33", name: "seed without repository", role: "org-admin", status: 403, reason: core.ReasonScopeExceedsPolicy},
		{id: "A-33", name: "seed two repositories", role: "org-admin", status: 403, reason: core.ReasonScopeExceedsPolicy,
			setup: func(f *fx) { f.gh.SetRepoEmpty("leniva-ab/empty-repo", true) },
			req:   core.TokenRequest{Repositories: []string{"empty-repo", "service-a"}}},
		{id: "A-33", name: "seed from another workflow", role: "org-admin", status: 403, reason: core.ReasonNoMatchingRule, matcher: "job_workflow_ref",
			mut: func(c map[string]any) {
				c["job_workflow_ref"] = "leniva-ab/service-a/.github/workflows/seed.yml@refs/heads/main"
			}},
		{id: "RF-3", name: "case-insensitive names collapse", role: "reader", status: 200,
			req:     core.TokenRequest{Repositories: []string{"Service-A", "service-a", "SERVICE-A", "service-b"}},
			mintIDs: repoIDs(3000001, 3000002), names: []string{"service-a", "service-b"},
			mintP: core.Permissions{"contents": "read", "metadata": "read"}},
		{id: "RF-3", name: "unknown name with known", role: "reader", status: 403, reason: core.ReasonScopeExceedsPolicy,
			req: core.TokenRequest{Repositories: []string{"Service-A", "Service-Z"}}},
		{id: "RF-3", name: "reader default is caller repo", role: "reader", status: 200,
			mintIDs: repoIDs(3000001), names: []string{"service-a"},
			mintP: core.Permissions{"contents": "read", "metadata": "read"}},
		{id: "reg", name: "no registration", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "registration",
			setup: func(f *fx) { f.fst.StateStore = store.NewStore() }},
		{id: "reg", name: "import failed registration", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "registration",
			setup: func(f *fx) {
				_ = f.st.PutRegistration(context.Background(), core.Registration{OwnerID: ownerID, Role: "release", AppID: 100, KeyRef: "x", Status: "IMPORT_FAILED"})
			}},
		{id: "A-16", name: "policy-shaped file in target repo is ignored", role: "release", status: 403, reason: core.ReasonNoMatchingRule, matcher: "protected_ref",
			mut: func(c map[string]any) { c["ref_protected"] = "false" },
			check: func(t *testing.T, f *fx) {
				for _, r := range f.gh.Requests() {
					if strings.Contains(r.Path, "/contents") || strings.HasPrefix(r.Path, "/repos/") {
						t.Fatalf("broker read repository data: %s %s", r.Method, r.Path)
					}
				}
			}},
		{id: "role", name: "unknown role", role: "nope", status: 400, reason: core.ReasonUnknownRole},
	}
	for _, r := range rows {
		t.Run(r.id+"/"+r.name, func(t *testing.T) {
			f := newFx(t)
			if r.setup != nil {
				r.setup(f)
			}
			f.build()
			raw := ""
			if r.token != nil {
				raw = r.token(f)
			} else {
				raw = f.token(r.role, r.mut)
			}
			req := r.req
			req.Role = r.role
			res, err := f.svc.Exchange(context.Background(), raw, req)
			if r.status == 200 {
				if err != nil {
					t.Fatalf("denied: %v / %v", err, err.Err)
				}
				ids, perms := f.gh.LastMint()
				if !slices.Equal(ids, r.mintIDs) {
					t.Fatalf("mint ids %v, want %v", ids, r.mintIDs)
				}
				if !permsEqual(perms, r.mintP) || !permsEqual(res.Permissions, r.mintP) {
					t.Fatalf("mint perms %v / result %v, want %v", perms, res.Permissions, r.mintP)
				}
				if !slices.Equal(res.Repositories, r.names) {
					t.Fatalf("names %v, want %v", res.Repositories, r.names)
				}
				if !f.gh.TokenValid(res.Token) || res.PolicyBundle != "sha256:"+f.bundle.SHA256 || res.AuditID == "" || res.ExpiresAt.IsZero() {
					t.Fatalf("bad result %+v", res)
				}
			} else {
				if err == nil {
					t.Fatalf("allowed, want %d %s", r.status, r.reason)
				}
				if err.Status != r.status || err.Reason != r.reason || err.Matcher != r.matcher {
					t.Fatalf("got %d %s %q, want %d %s %q", err.Status, err.Reason, err.Matcher, r.status, r.reason, r.matcher)
				}
				if res.Token != "" {
					t.Fatal("token returned with error")
				}
				if n := f.mintRequests(); n != r.mints {
					t.Fatalf("mint requests = %d, want %d", n, r.mints)
				}
				recs := f.au.Records()
				if len(recs) != 1 || recs[0].Kind != "deny" || recs[0].Decision != "deny" || recs[0].Reason != string(r.reason) {
					t.Fatalf("deny audit = %+v", recs)
				}
				if err.AuditID == "" || err.AuditID != recs[0].ID {
					t.Fatalf("error audit id %q, record %q", err.AuditID, recs[0].ID)
				}
				if recs[0].Matcher != r.matcher {
					t.Fatalf("audit matcher %q", recs[0].Matcher)
				}
			}
			if r.check != nil {
				r.check(t, f)
			}
		})
	}
}

func permsEqual(a, b core.Permissions) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// An unknown role and an oversized jti are refused before the replay store is touched, so a
// caller cannot burn a jti or fill the store with keys of its own size.
func TestExchangeRefusesBeforeReserve(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	reserved := func(key string) bool {
		fresh, err := f.st.Reserve(ctx, "jti", key, f.now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return !fresh
	}

	_, be, _ := f.exch("nope", func(c map[string]any) { c["jti"] = "unknown-role-jti" }, core.TokenRequest{})
	if be == nil || be.Reason != core.ReasonUnknownRole || be.Status != 400 {
		t.Fatalf("unknown role: %v", be)
	}
	if reserved("nope/unknown-role-jti") {
		t.Fatal("unknown role reserved the jti")
	}

	long := strings.Repeat("j", 257)
	_, be, _ = f.exch("release", func(c map[string]any) { c["jti"] = long }, core.TokenRequest{})
	if be == nil || be.Reason != core.ReasonOIDCInvalid || be.Status != 401 {
		t.Fatalf("long jti: %v", be)
	}
	if reserved("release/" + long) {
		t.Fatal("oversized jti was reserved")
	}
	ok := strings.Repeat("j", 256)
	if _, be, _ = f.exch("release", func(c map[string]any) { c["jti"] = ok }, core.TokenRequest{}); be != nil {
		t.Fatalf("256-byte jti: %v", be)
	}
}

func TestExchangeLogsDenialWithoutSecrets(t *testing.T) {
	f := newFx(t)
	f.logBuf = &bytes.Buffer{}
	f.build()
	_ = f.st.PutRegistration(context.Background(), core.Registration{OwnerID: ownerID, Role: "release", AppID: 100, KeyRef: "missing", Status: "registered"})
	res, be, raw := f.exch("release", nil, core.TokenRequest{})
	if be == nil || be.Reason != core.ReasonKMSUnavailable || be.AuditID == "" {
		t.Fatalf("exchange: %+v %+v", res, be)
	}
	line := f.logBuf.String()
	for _, want := range []string{`"audit_id":"` + be.AuditID + `"`, `"reason":"KMS_UNAVAILABLE"`, `"role":"release"`, `"owner_id":9000001`, `"error_class"`} {
		if !strings.Contains(line, want) {
			t.Fatalf("log lacks %s: %s", want, line)
		}
	}
	for _, secret := range []string{raw, strings.Split(raw, ".")[1], "missing"} {
		if strings.Contains(line, secret) {
			t.Fatalf("log carries %q: %s", secret, line)
		}
	}
}

func TestExchangeReplay(t *testing.T) {
	f := newFx(t)
	raw := f.token("release", nil)
	if _, err := f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"}); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"})
	if err == nil || err.Status != 401 || err.Reason != core.ReasonOIDCReplay {
		t.Fatalf("second = %v", err)
	}
	if n := f.mintRequests(); n != 1 {
		t.Fatalf("mints %d", n)
	}
	// the same jti is a different reservation for another role
	raw2 := f.iss.Sign(f.claims("reader", func(c map[string]any) { c["jti"] = "shared-jti" }))
	raw3 := f.iss.Sign(f.claims("release", func(c map[string]any) { c["jti"] = "shared-jti" }))
	if _, err := f.svc.Exchange(context.Background(), raw2, core.TokenRequest{Role: "reader"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Exchange(context.Background(), raw3, core.TokenRequest{Role: "release"}); err != nil {
		t.Fatalf("other role: %v", err)
	}
}

func TestExchangeReplayConcurrent(t *testing.T) {
	f := newFx(t)
	raw := f.token("release", nil)
	const n = 16
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, replay := 0, 0
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				ok++
			case err.Reason == core.ReasonOIDCReplay:
				replay++
			default:
				t.Errorf("unexpected %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || replay != n-1 {
		t.Fatalf("ok=%d replay=%d", ok, replay)
	}
}

func TestExchangeAuditFailureRevokes(t *testing.T) {
	f := newFx(t)
	f.au.FailWith(errors.New("audit down"))
	res, err := f.svc.Exchange(context.Background(), f.token("release", nil), core.TokenRequest{Role: "release"})
	if err == nil || err.Status != 503 || err.Reason != core.ReasonAuditUnavailable {
		t.Fatalf("err = %v", err)
	}
	if res.Token != "" {
		t.Fatal("token returned")
	}
	if err.AuditID != "audit-1" {
		t.Fatalf("audit id %q", err.AuditID)
	}
	if f.mintRequests() != 1 || f.gh.TokenValid(f.lastToken()) {
		t.Fatal("token not revoked")
	}
}

func TestExchangeRevokeSurvivesCancelledContext(t *testing.T) {
	f := newFx(t)
	f.au.FailWith(errors.New("audit down"))
	ctx, cancel := context.WithCancel(context.Background())
	raw := f.token("release", nil)
	cf := &cancelAudit{Audit: f.au, cancel: cancel}
	f.svc = exchange.New(exchange.Deps{
		Verifier: idgh.NewVerifier(idgh.VerifierOptions{Issuer: f.iss.URL, Audience: audience, JWKSURL: f.iss.JWKSURL, HTTPClient: http.DefaultClient, Now: func() time.Time { return f.now }}),
		Bundles:  map[int64]*policy.Bundle{ownerID: f.bundle}, Config: f.cfg, Custody: f.kc, Store: f.fst, Audit: cf,
		SCM: f.scm(), Now: func() time.Time { return f.now },
	})
	_, err := f.svc.Exchange(ctx, raw, core.TokenRequest{Role: "release"})
	if err == nil || err.Reason != core.ReasonAuditUnavailable {
		t.Fatalf("err = %v", err)
	}
	if f.mintRequests() != 1 || f.gh.TokenValid(f.lastToken()) {
		t.Fatal("token not revoked after context cancel")
	}
}

type cancelAudit struct {
	*memory.Audit
	cancel func()
}

func (c *cancelAudit) Write(ctx context.Context, r core.AuditRecord) error {
	if r.Kind == "token" {
		c.cancel()
	}
	return c.Audit.Write(ctx, r)
}

func TestExchangeAuditAllowRecord(t *testing.T) {
	f := newFx(t)
	res, err, _ := f.exch("release", nil, core.TokenRequest{})
	if err != nil {
		t.Fatal(err)
	}
	recs := f.au.Records()
	if len(recs) != 1 {
		t.Fatalf("records = %d", len(recs))
	}
	r := recs[0]
	sum := sha256.Sum256([]byte(res.Token))
	if r.Kind != "token" || r.Decision != "allow" || r.ID != res.AuditID || r.Role != "release" || r.OwnerID != ownerID {
		t.Fatalf("record = %+v", r)
	}
	if r.TokenSHA256 != hex.EncodeToString(sum[:]) || r.BundleSHA != "sha256:"+f.bundle.SHA256 {
		t.Fatalf("hashes = %+v", r)
	}
	if !slices.Equal(r.RepositoryIDs, []int64{3000001}) || !permsEqual(r.Permissions, core.Permissions{"contents": "write"}) {
		t.Fatalf("scope = %+v", r)
	}
	for _, k := range []string{"repository", "repository_id", "repository_owner_id", "ref", "sha", "run_id", "run_attempt",
		"actor", "actor_id", "job_workflow_ref", "job_workflow_sha", "event_name", "environment", "runner_environment", "jti"} {
		if _, ok := r.Claims[k]; !ok {
			t.Errorf("claims missing %s", k)
		}
	}
	if len(r.Claims) != 15 {
		t.Errorf("claims has %d keys", len(r.Claims))
	}
}

func TestExchangeInstallationCache(t *testing.T) {
	f := newFx(t)
	count := func() int {
		n := 0
		for _, r := range f.gh.Requests() {
			if r.Method == "GET" && r.Path == "/app/installations" {
				n++
			}
		}
		return n
	}
	for range 2 {
		if _, err, _ := f.exch("release", nil, core.TokenRequest{}); err != nil {
			t.Fatal(err)
		}
	}
	if count() != 1 {
		t.Fatalf("lookups = %d, want 1", count())
	}
	f.now = f.now.Add(14 * time.Minute)
	if _, err, _ := f.exch("release", nil, core.TokenRequest{}); err != nil || count() != 1 {
		t.Fatalf("at 14m: err=%v lookups=%d", err, count())
	}
	f.now = f.now.Add(2 * time.Minute)
	if _, err, _ := f.exch("release", nil, core.TokenRequest{}); err != nil || count() != 2 {
		t.Fatalf("at 16m: err=%v lookups=%d", err, count())
	}
	// cache is per role
	if _, err, _ := f.exch("reader", nil, core.TokenRequest{}); err != nil || count() != 3 {
		t.Fatalf("reader: err=%v lookups=%d", err, count())
	}
}

func (f *fx) lookups() int {
	n := 0
	for _, r := range f.gh.Requests() {
		if r.Method == "GET" && r.Path == "/app/installations" {
			n++
		}
	}
	return n
}

// A repository the org admin creates after the installation was cached must still be
// seedable: a miss refreshes the installation's repository list once.
func TestExchangeRefreshesInstallationOnMiss(t *testing.T) {
	f := newFx(t)
	f.gh.SetRepoEmpty("leniva-ab/empty-repo", true)
	if _, err, _ := f.exch("org-admin", nil, core.TokenRequest{Repositories: []string{"empty-repo"}}); err != nil {
		t.Fatal(err)
	}
	before := f.lookups()

	fresh := core.Repo{ID: 4000002, OwnerID: ownerID, Name: "fresh-repo", FullName: "leniva-ab/fresh-repo"}
	f.gh.AddRepo(f.insts["org-admin"], fresh)
	f.gh.SetRepoEmpty(fresh.FullName, true)
	res, err, _ := f.exch("org-admin", nil, core.TokenRequest{Repositories: []string{"fresh-repo"}})
	if err != nil || len(res.Repositories) != 1 || res.Repositories[0] != "fresh-repo" {
		t.Fatalf("seed of a new repository: %v %+v", err, res)
	}
	if f.lookups() != before+1 {
		t.Fatalf("lookups=%d want %d", f.lookups(), before+1)
	}

	// At most one refresh per key per 30 s: a second miss inside the window is denied
	// without another lookup, and a miss after it refreshes again.
	f.now = f.now.Add(10 * time.Second)
	if _, err, _ := f.exch("org-admin", nil, core.TokenRequest{Repositories: []string{"nope-repo"}}); err == nil || err.Reason != core.ReasonScopeExceedsPolicy {
		t.Fatalf("unknown repository: %v", err)
	}
	if f.lookups() != before+1 {
		t.Fatalf("refresh not rate limited: lookups=%d", f.lookups())
	}
	f.now = f.now.Add(25 * time.Second)
	if _, err, _ := f.exch("org-admin", nil, core.TokenRequest{Repositories: []string{"nope-repo"}}); err == nil || err.Reason != core.ReasonScopeExceedsPolicy {
		t.Fatalf("unknown repository: %v", err)
	}
	if f.lookups() != before+2 {
		t.Fatalf("lookups=%d want %d", f.lookups(), before+2)
	}
}

// After a rotation the new App has its own installation: the cache key includes the App ID.
func TestExchangeCacheKeyIncludesAppID(t *testing.T) {
	f := newFx(t)
	if _, err, _ := f.exch("release", nil, core.TokenRequest{}); err != nil {
		t.Fatal(err)
	}
	before := f.lookups()
	reg, _, _ := f.st.GetRegistration(context.Background(), ownerID, "release")

	newApp, newInst := int64(500), int64(9500)
	priv := appKey(t, 0)
	f.gh.TrustAppKey(newApp, &priv.PublicKey)
	f.gh.AddInstallation(newApp, newInst, ownerID)
	f.keyRefs[newApp] = reg.KeyRef
	for _, r := range []core.Repo{{ID: 3000001, OwnerID: ownerID, Name: "service-a", FullName: "leniva-ab/service-a"}} {
		f.gh.AddRepo(newInst, r)
	}
	if err := f.st.PutRegistration(context.Background(), core.Registration{
		OwnerID: ownerID, Role: "release", AppID: newApp, KeyRef: reg.KeyRef, Status: "registered",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err, _ := f.exch("release", nil, core.TokenRequest{}); err != nil {
		t.Fatal(err)
	}
	if f.lookups() != before+1 {
		t.Fatalf("lookups=%d want %d: the old App's installation was reused", f.lookups(), before+1)
	}
}

func TestExchangeAuditNeverHoldsToken(t *testing.T) {
	f := newFx(t)
	var strs []string
	var raws []string
	collect := func(raw string, res core.TokenResult, err *core.BrokerError) {
		raws = append(raws, raw)
		if res.Token != "" {
			raws = append(raws, res.Token)
		}
		if err != nil {
			strs = append(strs, err.Error())
			if err.Err != nil {
				strs = append(strs, err.Err.Error())
			}
		}
	}
	// allow, deny, replay, scm failure, audit failure
	raw := f.token("release", nil)
	res, err := f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"})
	if err != nil {
		t.Fatal(err)
	}
	collect(raw, res, err)
	res, err = f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"})
	collect(raw, res, err)
	raw = f.token("release", func(c map[string]any) { c["ref_protected"] = "false" })
	res, err = f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"})
	collect(raw, res, err)
	f.gh.FailNext("/app/installations/"+strconv.FormatInt(f.insts["reader"], 10)+"/access_tokens", 500)
	raw = f.token("reader", nil)
	res, err = f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "reader"})
	collect(raw, res, err)
	f.au.FailWith(errors.New("down"))
	raw = f.token("release", nil)
	res, err = f.svc.Exchange(context.Background(), raw, core.TokenRequest{Role: "release"})
	collect(raw, res, err)
	f.au.FailWith(nil)

	blob, jerr := json.Marshal(f.au.Records())
	if jerr != nil {
		t.Fatal(jerr)
	}
	all := string(blob) + strings.Join(strs, "\n")
	secrets := append(raws, f.gh.IssuedTokens()...)
	for _, s := range secrets {
		if s != "" && strings.Contains(all, s) {
			t.Fatalf("audit or error text holds a token")
		}
		if i := strings.Index(s, "."); i > 0 && len(s) > 40 && strings.Contains(all, s[i:]) {
			t.Fatalf("audit or error text holds a token body")
		}
	}
}

func TestExchangeMintFailure(t *testing.T) {
	f := newFx(t)
	if _, err, _ := f.exch("release", nil, core.TokenRequest{}); err != nil {
		t.Fatal(err)
	}
	f.gh.FailNext("/app/installations/"+strconv.FormatInt(f.insts["release"], 10)+"/access_tokens", 500)
	_, err, _ := f.exch("release", nil, core.TokenRequest{})
	if err == nil || err.Status != 503 || err.Reason != core.ReasonSCMUnavailable {
		t.Fatalf("err = %v", err)
	}
	if n := f.mintRequests(); n != 2 {
		t.Fatalf("mints = %d", n)
	}
}

func TestMintInternalAllowlist(t *testing.T) {
	f := newFx(t)
	cases := []struct {
		name  string
		role  string
		perms core.Permissions
		ok    bool
	}{
		{"org-admin administration read", "org-admin", core.Permissions{"administration": "read"}, true},
		{"org-admin organization administration read", "org-admin", core.Permissions{"organization_administration": "read"}, true},
		{"org-admin metadata read", "org-admin", core.Permissions{"metadata": "read"}, true},
		{"org-admin administration write", "org-admin", core.Permissions{"administration": "write"}, false},
		{"org-admin one write among reads", "org-admin", core.Permissions{"administration": "read", "contents": "write"}, false},
		{"release is not an in-broker role", "release", core.Permissions{"contents": "read"}, false},
		{"reader is not an in-broker role", "reader", core.Permissions{"contents": "read"}, false},
	}
	for _, tc := range cases {
		tok, err := f.svc.MintInternal(context.Background(), ownerID, tc.role, []int64{3000001}, tc.perms)
		if tc.ok {
			if err != nil || tok.Value == "" {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		var be *core.BrokerError
		if !errors.As(err, &be) || be.Reason != core.ReasonScopeExceedsPolicy {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}
