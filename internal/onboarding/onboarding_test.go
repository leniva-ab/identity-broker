package onboarding_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"html"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/fake"
	idgh "github.com/leniva-ab/identity-broker/internal/identity/github"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
	"github.com/leniva-ab/identity-broker/internal/policy"
	scmgh "github.com/leniva-ab/identity-broker/internal/scm/github"
	secrets "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	store "github.com/leniva-ab/identity-broker/internal/store/memory"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

const (
	audience  = "ibroker.test"
	ownerID   = int64(9000001)
	publicURL = "https://broker.example.test"
	anchorWF  = "leniva-ab/infra/.github/workflows/onboard.yml@refs/heads/main"
	anchorEnv = "onboarding"
	policyRep = int64(1000001)
	agentURL  = "https://agent.example.test"
	agentSA   = "agent@p.iam.gserviceaccount.com"
)

var epoch = time.Now().Truncate(time.Second)

var (
	keyMu sync.Mutex
	keys  []*rsa.PrivateKey
)

// newKey hands out RSA keys generated once per run; generation dominates test time.
func newKey(t *testing.T, i int) *rsa.PrivateKey {
	keyMu.Lock()
	defer keyMu.Unlock()
	for len(keys) <= i {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
	}
	return keys[i]
}

type fx struct {
	others map[int64]*policy.Bundle // other owners the service knows
	t      *testing.T
	now    time.Time
	iss    *oidc.Issuer
	gh     *fakegh.Server
	kc     *fake.Custody
	st     *store.Store
	au     *memory.Audit
	sec    *secrets.Secrets
	bundle *policy.Bundle
	cfg    *config.Config
	scm    core.SCM
	// store replaces the state store the service sees.
	store core.StateStore
	svc   *onboarding.Service
	seq   atomic.Int64
}

func newFx(t *testing.T) *fx {
	t.Helper()
	f := &fx{t: t, now: epoch}
	f.iss = oidc.NewIssuer(t)
	f.gh = fakegh.New(t)
	f.kc = fake.New()
	f.st = store.NewStoreWithClock(func() time.Time { return f.now })
	f.au = memory.NewAudit()
	f.sec = secrets.NewSecrets()
	b, err := policy.LoadDir("../policy/testdata/valid")
	if err != nil {
		t.Fatal(err)
	}
	b.SHA256 = strings.Repeat("ab", 32)
	f.bundle = b
	f.cfg = &config.Config{
		Audience: audience, PublicURL: publicURL, GitHubWeb: "https://github.com",
		Owners: []config.OwnerConfig{{
			OwnerID: ownerID, Login: "leniva-ab", Kind: "organization", PolicyRepositoryID: policyRep,
			Onboarding: config.Anchor{WorkflowRef: anchorWF, Environment: anchorEnv},
		}},
		DisabledRoles: []string{"reporter"},
	}
	f.scm = scmgh.New(f.gh.URL, http.DefaultClient)
	f.build()
	return f
}

func (f *fx) stateStore() core.StateStore {
	if f.store != nil {
		return f.store
	}
	return f.st
}

func (f *fx) build() {
	bundles := map[int64]*policy.Bundle{ownerID: f.bundle}
	maps.Copy(bundles, f.others)
	v := idgh.NewVerifier(idgh.VerifierOptions{
		Issuer: f.iss.URL, Audience: audience, JWKSURL: f.iss.JWKSURL,
		HTTPClient: http.DefaultClient, Now: func() time.Time { return f.now },
	})
	f.svc = onboarding.New(onboarding.Deps{
		Verifier: v, Agent: agentid.NewFake(v), Bundles: bundles, Config: f.cfg,
		Custody: f.kc, Store: f.stateStore(), Audit: f.au, SCM: f.scm,
		Now: func() time.Time { return f.now },
		NewID: func() string {
			return "audit-" + strconv.FormatInt(f.seq.Add(1), 10)
		},
	})
}

var jtiSeq int

func (f *fx) claims(mut func(map[string]any)) map[string]any {
	jtiSeq++
	c := map[string]any{
		"iss": f.iss.URL, "aud": audience,
		"exp": f.now.Add(5 * time.Minute).Unix(), "nbf": f.now.Unix(), "iat": f.now.Unix(),
		"jti": "jti-" + strconv.Itoa(jtiSeq), "repository": "leniva-ab/identity-broker-policy",
		"repository_id": strconv.FormatInt(policyRep, 10), "repository_owner_id": strconv.FormatInt(ownerID, 10),
		"ref": "refs/heads/main", "ref_protected": "true", "event_name": "workflow_dispatch",
		"runner_environment": "github-hosted", "sha": "def456", "run_id": "789",
		"run_attempt": "1", "actor": "octo", "actor_id": "42",
		"workflow_ref":     "leniva-ab/infra/.github/workflows/onboard.yml@refs/heads/main",
		"job_workflow_ref": anchorWF, "job_workflow_sha": "abc123", "environment": anchorEnv,
	}
	if mut != nil {
		mut(c)
	}
	return c
}

func (f *fx) start(role string, rotate bool, mut func(map[string]any)) (string, *core.BrokerError) {
	return f.svc.Start(context.Background(), f.iss.Sign(f.claims(mut)), role, rotate)
}

// stateOf extracts the state token from a Start URL.
func stateOf(t *testing.T, u string) string {
	t.Helper()
	i := strings.LastIndex(u, "/")
	if !strings.HasPrefix(u, publicURL+"/v1/apps/onboarding/") || i < 0 {
		t.Fatalf("unexpected onboarding url %q", u)
	}
	return u[i+1:]
}

func (f *fx) mustStart(role string, rotate bool) string {
	f.t.Helper()
	u, be := f.start(role, rotate, nil)
	if be != nil {
		f.t.Fatalf("start %s: %v", role, be)
	}
	return stateOf(f.t, u)
}

// ref is the key reference the service resolves for role from the fixture's bundle.
func (f *fx) ref(role string) string {
	return config.KeyRefFor(&f.bundle.Owner, f.cfg.DeployKeyRing(), ownerID, role)
}

func (f *fx) emptySlot(role string) string {
	ref := f.ref(role)
	f.kc.Create(ref)
	return ref
}

// register plays the agent for a started state: it claims, puts the App's key into the claimed
// slot and reports the result, which the broker verifies against the fake GitHub.
func (f *fx) register(state, role string, appID int64, k *rsa.PrivateKey) *core.BrokerError {
	f.t.Helper()
	cl, be := f.claim(agentSA, state)
	if be != nil {
		return be
	}
	return f.result(agentSA, f.imported(role, state, appID, k, cl.KeyRef))
}

// onboard starts and registers a fresh App for role.
func (f *fx) onboard(role string, appID int64, ki int) {
	f.t.Helper()
	if be := f.register(f.mustStart(role, false), role, appID, newKey(f.t, ki)); be != nil {
		f.t.Fatalf("register %s: %v", role, be)
	}
}

func TestOnboardingHappyPath(t *testing.T) {
	f := newFx(t)
	ref := f.emptySlot("release")
	state := f.mustStart("release", false)

	page, be := f.svc.Page(context.Background(), state)
	if be != nil || !strings.Contains(string(page), "https://github.com/organizations/leniva-ab/settings/apps/new?state="+state) {
		t.Fatalf("page: %v %s", be, page)
	}

	if be := f.register(state, "release", 555, newKey(t, 0)); be != nil {
		t.Fatalf("register: %v", be)
	}

	reg, ok, err := f.st.GetRegistration(context.Background(), ownerID, "release")
	if err != nil || !ok {
		t.Fatalf("registration: %v %v", ok, err)
	}
	if reg.AppID != 555 || reg.Status != "registered" || reg.KeyRef != ref || reg.Slug != "leniva-ab-release" || reg.ClientID != "Iv1.abc" || reg.Role != "release" || reg.OwnerID != ownerID {
		t.Fatalf("registration %+v", reg)
	}
	if ks, _ := f.kc.Describe(context.Background(), ref); ks != core.KeyEnabled {
		t.Fatalf("key state %v", ks)
	}
	jwt, err := core.BuildAppJWT(context.Background(), f.kc, ref, 555, f.now)
	if err != nil {
		t.Fatalf("imported key cannot sign: %v", err)
	}
	if parts := strings.Split(jwt, "."); len(parts) != 3 {
		t.Fatal("bad jwt")
	}

	var events []string
	for _, r := range f.au.Records() {
		if r.Decision != "allow" || r.Kind != "onboarding" {
			t.Fatalf("audit record %+v", r)
		}
		events = append(events, r.Detail["event"].(string))
	}
	if !slices.Equal(events[:2], []string{"start", "claim"}) || events[len(events)-1] != "result" {
		t.Fatalf("audit events %v", events)
	}
	last := f.au.Records()[len(events)-1]
	if last.Detail["app_id"] != int64(555) || last.Detail["key_ref"] != ref || last.OwnerID != ownerID || last.Role != "release" {
		t.Fatalf("result audit %+v", last)
	}
}

func TestAnchorMismatch(t *testing.T) {
	cases := map[string]func(map[string]any){
		"wrong workflow": func(c map[string]any) {
			c["job_workflow_ref"] = "leniva-ab/infra/.github/workflows/other.yml@refs/heads/main"
		},
		"wrong environment": func(c map[string]any) { c["environment"] = "staging" },
		"no environment":    func(c map[string]any) { delete(c, "environment") },
		"wrong repository":  func(c map[string]any) { c["repository_id"] = "424242" },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			f.emptySlot("release")
			_, be := f.start("release", false, mut)
			if be == nil || be.Status != 403 || be.Reason != core.ReasonNoMatchingRule || be.Matcher != "anchor" || be.AuditID == "" {
				t.Fatalf("err %+v", be)
			}
			recs := f.au.Records()
			if len(recs) != 1 || recs[0].Kind != "deny" || recs[0].Matcher != "anchor" {
				t.Fatalf("audit %+v", recs)
			}
		})
	}

	t.Run("actor anchor", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		f.cfg.Owners[0].Onboarding = config.Anchor{WorkflowRef: anchorWF, ActorID: 42}
		f.build()
		unprotected := func(actor string) func(map[string]any) {
			return func(c map[string]any) { c["ref_protected"] = "false"; c["actor_id"] = actor }
		}
		if _, be := f.start("release", false, unprotected("42")); be != nil {
			t.Fatalf("owner admin on unprotected ref: %v", be)
		}
		_, be := f.start("release", false, unprotected("43"))
		if be == nil || be.Reason != core.ReasonNoMatchingRule || be.Matcher != "anchor_actor" {
			t.Fatalf("other actor on unprotected ref: %+v", be)
		}
		_, be = f.start("release", false, func(c map[string]any) { c["actor_id"] = "43" })
		if be == nil || be.Matcher != "anchor_actor" {
			t.Fatalf("other actor on protected ref: %+v", be)
		}
	})

	t.Run("environment anchor any actor on protected ref", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		if _, be := f.start("release", false, func(c map[string]any) { c["actor_id"] = "99" }); be != nil {
			t.Fatalf("protected ref: %v", be)
		}
	})

	t.Run("environment anchor needs protection", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		_, be := f.start("release", false, func(c map[string]any) { c["ref_protected"] = "false" })
		if be == nil || be.Matcher != "anchor_protection" {
			t.Fatalf("unprotected ref: %+v", be)
		}
	})
}

func TestStartDenials(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")

	_, be := f.start("release", false, func(c map[string]any) { c["repository_owner_id"] = "777" })
	if be == nil || be.Status != 403 || be.Reason != core.ReasonOwnerNotTrusted {
		t.Fatalf("owner: %+v", be)
	}
	_, be = f.start("nope", false, nil)
	if be == nil || be.Status != 400 || be.Reason != core.ReasonUnknownRole {
		t.Fatalf("role: %+v", be)
	}
	_, be = f.start("reporter", false, nil)
	if be == nil || be.Status != 400 || be.Reason != core.ReasonRoleDisabled {
		t.Fatalf("disabled: %+v", be)
	}
	_, be = f.svc.Start(context.Background(), "garbage", "release", false)
	if be == nil || be.Status != 401 || be.AuditID == "" {
		t.Fatalf("garbage token: %+v", be)
	}

	tok := f.iss.Sign(f.claims(nil))
	if _, be := f.svc.Start(context.Background(), tok, "release", false); be != nil {
		t.Fatal(be)
	}
	_, be = f.svc.Start(context.Background(), tok, "release", false)
	if be == nil || be.Status != 401 || be.Reason != core.ReasonOIDCReplay {
		t.Fatalf("replay: %+v", be)
	}
}

func TestStartRefusesOversizedJTI(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	_, be := f.start("release", false, func(c map[string]any) { c["jti"] = strings.Repeat("j", 257) })
	if be == nil || be.Status != 401 || be.Reason != core.ReasonOIDCInvalid {
		t.Fatalf("long jti: %+v", be)
	}
	if _, be := f.start("release", false, func(c map[string]any) { c["jti"] = strings.Repeat("j", 256) }); be != nil {
		t.Fatalf("256-byte jti: %+v", be)
	}
}

func TestAlreadyOnboarded(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	f.onboard("release", 600, 0)

	_, be := f.start("release", false, nil)
	if be == nil || be.Status != 409 || be.Reason != core.ReasonAlreadyOnboarded || be.AuditID == "" {
		t.Fatalf("second onboarding: %+v", be)
	}
	// An enabled key without a registration is just as taken.
	f2 := newFx(t)
	ref := f2.emptySlot("reader")
	k := newKey(t, 1)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := f2.kc.Import(context.Background(), ref, der); err != nil {
		t.Fatal(err)
	}
	_, be = f2.start("reader", false, nil)
	if be == nil || be.Status != 409 || be.Reason != core.ReasonAlreadyOnboarded {
		t.Fatalf("enabled key: %+v", be)
	}
}

func TestMissingKeySlot(t *testing.T) {
	f := newFx(t)
	_, be := f.start("release", false, nil)
	if be == nil || be.Status != 400 || be.Reason != core.ReasonBadRequest || be.Matcher != "key" {
		t.Fatalf("missing slot: %+v", be)
	}
}

func TestRotation(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	normal := f.emptySlot("release")

	// Rotation needs an existing registration.
	if _, be := f.start("release", true, nil); be == nil || be.Status != 400 || be.Reason != core.ReasonBadRequest {
		t.Fatalf("rotate before onboarding: %+v", be)
	}
	f.onboard("release", 700, 0)

	// The -next slot is missing.
	if _, be := f.start("release", true, nil); be == nil || be.Status != 400 || be.Matcher != "key" {
		t.Fatalf("rotate without next slot: %+v", be)
	}
	next := normal + "-next"
	f.kc.Create(next)

	state := f.mustStart("release", true)
	st, ok, _ := f.st.PeekOnboardingState(ctx, state, f.now)
	if !ok || !st.Rotate || st.KeyRef != next {
		t.Fatalf("state %+v ok=%v", st, ok)
	}
	k := newKey(t, 1)
	if be := f.register(state, "release", 701, k); be != nil {
		t.Fatalf("register: %v", be)
	}
	// The live App keeps serving; the new one waits as pending.
	reg, _, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if reg.AppID != 700 || reg.KeyRef != normal || reg.Status != "registered" {
		t.Fatalf("live registration changed: %+v", reg)
	}
	pend, ok, _ := f.st.GetRegistration(ctx, ownerID, "release@next")
	if !ok || pend.AppID != 701 || pend.KeyRef != next || pend.Status != "pending" {
		t.Fatalf("pending registration %+v ok=%v", pend, ok)
	}
	if ks, _ := f.kc.Describe(ctx, next); ks != core.KeyEnabled {
		t.Fatalf("next key %v", ks)
	}
	if ks, _ := f.kc.Describe(ctx, normal); ks != core.KeyEnabled {
		t.Fatalf("normal key %v", ks)
	}
	// A second rotation while one is pending targets the same, enabled slot.
	if _, be := f.start("release", true, nil); be == nil || be.Status != 409 || be.Reason != core.ReasonAlreadyOnboarded {
		t.Fatalf("rotate while pending: %+v", be)
	}

	// Promote needs the new App to be installed.
	f.gh.TrustAppKey(701, &k.PublicKey)
	if be := f.promote("release"); be == nil || be.Status != 400 || be.Matcher != "installation" {
		t.Fatalf("promote without installation: %+v", be)
	}
	if reg, _, _ := f.st.GetRegistration(ctx, ownerID, "release"); reg.AppID != 700 {
		t.Fatalf("failed promote changed the live App: %+v", reg)
	}
	f.gh.AddInstallation(701, 9701, ownerID)
	if be := f.promote("release"); be != nil {
		t.Fatalf("promote: %v", be)
	}
	reg, _, _ = f.st.GetRegistration(ctx, ownerID, "release")
	if reg.AppID != 701 || reg.KeyRef != next || reg.Status != "registered" || reg.Role != "release" {
		t.Fatalf("promoted registration %+v", reg)
	}
	if _, ok, _ := f.st.GetRegistration(ctx, ownerID, "release@next"); ok {
		t.Fatal("pending registration survived the promotion")
	}
	if got, ok, _ := f.st.GetRegistrationByAppID(ctx, 701); !ok || got.Role != "release" {
		t.Fatalf("by app id: %+v ok=%v", got, ok)
	}
	if be := f.promote("release"); be == nil || be.Matcher != "pending" {
		t.Fatalf("promote with nothing pending: %+v", be)
	}

	// The live registration sits in -next, so the next rotation targets the base slot.
	if _, be := f.start("release", true, nil); be == nil || be.Status != 409 || be.Reason != core.ReasonAlreadyOnboarded {
		t.Fatalf("rotate into enabled base slot: %+v", be)
	}
	f.kc.Reset(normal)
	state = f.mustStart("release", true)
	st, ok, _ = f.st.PeekOnboardingState(ctx, state, f.now)
	if !ok || st.KeyRef != normal {
		t.Fatalf("second rotation target %+v", st)
	}
	k = newKey(t, 2)
	if be := f.register(state, "release", 702, k); be != nil {
		t.Fatalf("second register: %v", be)
	}
	reg, _, _ = f.st.GetRegistration(ctx, ownerID, "release")
	if reg.AppID != 701 {
		t.Fatalf("live registration %+v", reg)
	}
	if pend, _, _ := f.st.GetRegistration(ctx, ownerID, "release@next"); pend.AppID != 702 || pend.KeyRef != normal {
		t.Fatalf("pending %+v", pend)
	}
}

func (f *fx) promote(role string) *core.BrokerError {
	return f.svc.Promote(context.Background(), f.iss.Sign(f.claims(nil)), role)
}

func TestPromoteChecksAnchor(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	if be := f.svc.Promote(context.Background(), f.iss.Sign(f.claims(func(c map[string]any) { c["environment"] = "other" })), "release"); be == nil || be.Reason != core.ReasonNoMatchingRule || be.AuditID == "" {
		t.Fatalf("wrong anchor: %+v", be)
	}
	if be := f.svc.Promote(context.Background(), f.iss.Sign(f.claims(func(c map[string]any) { c["ref_protected"] = "false" })), "release"); be == nil || be.Matcher != "anchor_protection" {
		t.Fatalf("unprotected promote: %+v", be)
	}
	if be := f.promote("nope"); be == nil || be.Reason != core.ReasonUnknownRole {
		t.Fatalf("unknown role: %+v", be)
	}
}

func TestPromoteChecksAnchorActor(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	f.cfg.Owners[0].Onboarding = config.Anchor{WorkflowRef: anchorWF, ActorID: 42}
	f.build()
	be := f.svc.Promote(context.Background(), f.iss.Sign(f.claims(func(c map[string]any) { c["actor_id"] = "43" })), "release")
	if be == nil || be.Reason != core.ReasonNoMatchingRule || be.Matcher != "anchor_actor" {
		t.Fatalf("other actor: %+v", be)
	}
}

func TestRotationAppNameDiffersPerSlot(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	normal := f.emptySlot("release")
	f.onboard("release", 720, 0)
	f.kc.Create(normal + "-next")
	page, be := f.svc.Page(ctx, f.mustStart("release", true))
	if be != nil {
		t.Fatal(be)
	}
	if got := pageManifest(t, page).Name; got != "leniva-ab-release-2" {
		t.Fatalf("rotation app name %q", got)
	}
}

func TestSecondStartCannotClobberFirstRegistration(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("release")
	s1 := f.mustStart("release", false)
	s2 := f.mustStart("release", false)
	k := newKey(t, 0)
	if be := f.register(s1, "release", 1000, k); be != nil {
		t.Fatal(be)
	}
	// The second agent reports an App whose key is the one already in the slot.
	if _, be := f.claim(agentSA, s2); be != nil {
		t.Fatal(be)
	}
	m := f.bundle.Manifests["release"]
	f.gh.TrustAppKey(1001, &k.PublicKey)
	f.gh.SetApp(1001, core.AppInfo{ID: 1001, OwnerID: ownerID, Slug: "leniva-ab-release", ClientID: "Iv1.abc", Permissions: m.DefaultPermissions, Events: m.DefaultEvents})
	be := f.result(agentSA, onboarding.ResultRequest{State: s2, AppID: 1001, ClientID: "Iv1.abc", Slug: "leniva-ab-release", Outcome: "imported"})
	if be == nil || be.Status != 409 || be.Reason != core.ReasonAlreadyOnboarded {
		t.Fatalf("second result: %+v", be)
	}
	reg, _, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if reg.AppID != 1000 || reg.Status != "registered" || reg.KeyRef != ref {
		t.Fatalf("first registration damaged: %+v", reg)
	}
}

func TestStateReuseExpiredMissing(t *testing.T) {
	ctx := context.Background()

	t.Run("reuse", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		state := f.mustStart("release", false)
		if _, be := f.claim(agentSA, state); be != nil {
			t.Fatal(be)
		}
		_, be := f.claim(agentSA, state)
		wantDeny(t, be, 400, core.ReasonBadRequest)
	})
	t.Run("expired", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		state := f.mustStart("release", false)
		f.now = f.now.Add(10*time.Minute + time.Second)
		_, be := f.claim(agentSA, state)
		wantDeny(t, be, 400, core.ReasonBadRequest)
		if _, be := f.svc.Page(ctx, state); be == nil || be.Status != 400 {
			t.Fatalf("expired page: %+v", be)
		}
	})
	t.Run("missing", func(t *testing.T) {
		f := newFx(t)
		_, be := f.claim(agentSA, "no-such-state")
		wantDeny(t, be, 400, core.ReasonBadRequest)
		if _, be := f.svc.Page(ctx, "no-such-state"); be == nil || be.Status != 400 {
			t.Fatalf("missing page: %+v", be)
		}
	})
	t.Run("state shape", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		s := f.mustStart("release", false)
		raw, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil || len(raw) != 32 {
			t.Fatalf("state %q: %v len=%d", s, err, len(raw))
		}
		st, ok, _ := f.st.PeekOnboardingState(ctx, s, f.now)
		if !ok || !st.ExpiresAt.Equal(f.now.Add(10*time.Minute)) {
			t.Fatalf("expiry %+v", st)
		}
	})
}

func TestPeekDoesNotConsume(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.emptySlot("release")
	state := f.mustStart("release", false)
	for i := 0; i < 3; i++ {
		if _, be := f.svc.Page(ctx, state); be != nil {
			t.Fatalf("page %d: %v", i, be)
		}
	}
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatalf("claim after page loads: %v", be)
	}
}

type manifestDoc struct {
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	RedirectURL        string            `json:"redirect_url"`
	Public             bool              `json:"public"`
	DefaultPermissions map[string]string `json:"default_permissions"`
	DefaultEvents      []string          `json:"default_events"`
	HookAttributes     struct {
		URL    string `json:"url"`
		Active bool   `json:"active"`
	} `json:"hook_attributes"`
}

var (
	manifestRe = regexp.MustCompile(`name="manifest" value="([^"]*)"`)
	actionRe   = regexp.MustCompile(`<form[^>]* action="([^"]*)"`)
	scriptRe   = regexp.MustCompile(`(?s)<script>(.*?)</script>`)
)

func pageManifest(t *testing.T, page []byte) manifestDoc {
	t.Helper()
	m := manifestRe.FindSubmatch(page)
	if m == nil {
		t.Fatalf("no manifest input in %s", page)
	}
	var doc manifestDoc
	if err := json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), &doc); err != nil {
		t.Fatalf("manifest json: %v", err)
	}
	return doc
}

func TestPageManifest(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		role    string
		webhook bool
	}{{"release", false}, {"deps-approve", true}, {"deploy-gate", true}, {"org-admin", true}, {"reader", false}}
	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			f := newFx(t)
			f.emptySlot(tc.role)
			state := f.mustStart(tc.role, false)
			page, be := f.svc.Page(ctx, state)
			if be != nil {
				t.Fatal(be)
			}
			doc := pageManifest(t, page)
			src := f.bundle.Manifests[tc.role]
			if doc.Name != "leniva-ab-"+tc.role || doc.URL != publicURL || doc.RedirectURL != agentURL+"/callback" || doc.Public {
				t.Fatalf("manifest %+v", doc)
			}
			if !mapsEqual(doc.DefaultPermissions, src.DefaultPermissions) || !slices.Equal(doc.DefaultEvents, src.DefaultEvents) {
				t.Fatalf("permissions or events differ from bundle: %+v", doc)
			}
			if doc.HookAttributes.Active != tc.webhook {
				t.Fatalf("hook active = %v", doc.HookAttributes.Active)
			}
			if tc.webhook && doc.HookAttributes.URL != publicURL+"/v1/webhooks/github" {
				t.Fatalf("hook url %q", doc.HookAttributes.URL)
			}
		})
	}
}

func mapsEqual(a map[string]string, b core.Permissions) bool {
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

func TestPageSecurityHeadersAndScriptHash(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	state := f.mustStart("release", false)
	page, be := f.svc.Page(context.Background(), state)
	if be != nil {
		t.Fatal(be)
	}
	m := scriptRe.FindSubmatch(page)
	if m == nil {
		t.Fatalf("no inline script in %s", page)
	}
	sum := sha256.Sum256(m[1])
	want := "default-src 'none'; form-action https://github.com; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if got := f.svc.PageCSP(); got != want {
		t.Fatalf("csp\n got %q\nwant %q", got, want)
	}
	if strings.Count(string(page), "<script") != 1 {
		t.Fatal("page must carry exactly one script")
	}
}

func TestPageEscapesManifest(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	f.bundle.Manifests["release"] = func() policy.Manifest {
		m := f.bundle.Manifests["release"]
		m.Description = `x"><script>alert(1)</script>`
		return m
	}()
	state := f.mustStart("release", false)
	page, be := f.svc.Page(context.Background(), state)
	if be != nil {
		t.Fatal(be)
	}
	if strings.Count(string(page), "<script") != 1 || strings.Contains(string(page), `x"><script>`) {
		t.Fatalf("manifest value not escaped: %s", page)
	}
}

func TestPersonalAccountURL(t *testing.T) {
	f := newFx(t)
	f.cfg.Owners[0].Kind = "user"
	f.emptySlot("release")
	f.build()
	state := f.mustStart("release", false)
	page, be := f.svc.Page(context.Background(), state)
	if be != nil {
		t.Fatal(be)
	}
	m := actionRe.FindSubmatch(page)
	if m == nil {
		t.Fatalf("no form action in %s", page)
	}
	if got, want := html.UnescapeString(string(m[1])), "https://github.com/settings/apps/new?state="+state; got != want {
		t.Fatalf("action %q, want %q", got, want)
	}
	if _, err := url.Parse(string(m[1])); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubWebOverride(t *testing.T) {
	f := newFx(t)
	f.cfg.GitHubWeb = "http://127.0.0.1:9999"
	f.emptySlot("release")
	f.build()
	state := f.mustStart("release", false)
	page, _ := f.svc.Page(context.Background(), state)
	if !strings.Contains(string(page), "http://127.0.0.1:9999/organizations/leniva-ab/settings/apps/new?state="+state) {
		t.Fatalf("page %s", page)
	}
	if !strings.Contains(f.svc.PageCSP(), "form-action http://127.0.0.1:9999;") {
		t.Fatalf("csp %q", f.svc.PageCSP())
	}
}

func TestRotationStoredBareNextRotatesToBase(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.bundle.Owner.Custody = &policy.Custody{GCPKeyRing: "projects/o/locations/l/keyRings/r"}
	base := f.emptySlot("release")
	bareNext := config.KeyRef(ownerID, "release") + "-next"
	if base == config.KeyRef(ownerID, "release") {
		t.Fatal("fixture must resolve an absolute reference")
	}
	_ = f.st.PutRegistration(ctx, core.Registration{OwnerID: ownerID, Role: "release", AppID: 800, KeyRef: bareNext, Status: "registered"})
	state := f.mustStart("release", true)
	st, ok, _ := f.st.PeekOnboardingState(ctx, state, f.now)
	if !ok || st.KeyRef != base {
		t.Fatalf("rotation target %q, want base %q", st.KeyRef, base)
	}
}

func TestRotationRoleEndingInNextKeepsLiveKey(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.bundle.Manifests["x-next"] = f.bundle.Manifests["release"]
	live := f.emptySlot("x-next")
	f.kc.Create(live + "-next")
	_ = f.st.PutRegistration(ctx, core.Registration{OwnerID: ownerID, Role: "x-next", AppID: 801, KeyRef: live, Status: "registered"})
	state := f.mustStart("x-next", true)
	st, ok, _ := f.st.PeekOnboardingState(ctx, state, f.now)
	if !ok || st.KeyRef != live+"-next" {
		t.Fatalf("rotation target %q, want %q", st.KeyRef, live+"-next")
	}
}

// barrierStore holds the slot reservation of each result until two arrived, so both results
// reach the slot at the same moment.
type barrierStore struct {
	core.StateStore
	n       atomic.Int32
	release chan struct{}
}

func (b *barrierStore) Reserve(ctx context.Context, kind, key string, exp time.Time) (bool, error) {
	if kind == "onboarding-slot" {
		if b.n.Add(1) == 2 {
			close(b.release)
		}
		<-b.release
	}
	return b.StateStore.Reserve(ctx, kind, key, exp)
}

// Two results into one slot at the same moment: exactly one registers, the other gets 409 and
// leaves the winner's registration alone (SPEC §7 step 9).
func TestConcurrentResultsOneWinner(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("release")
	f.store = &barrierStore{StateStore: f.st, release: make(chan struct{})}
	f.build()
	s1, s2 := f.mustStart("release", false), f.mustStart("release", false)
	for _, s := range []string{s1, s2} {
		if _, be := f.claim(agentSA, s); be != nil {
			t.Fatal(be)
		}
	}
	k := newKey(t, 0)
	req1 := f.imported("release", s1, 1100, k, ref)
	// The second agent reports an App whose key is the one now in the slot.
	m := f.bundle.Manifests["release"]
	f.gh.TrustAppKey(1101, &k.PublicKey)
	f.gh.SetApp(1101, core.AppInfo{ID: 1101, OwnerID: ownerID, Slug: "leniva-ab-release", ClientID: "Iv1.abc", Permissions: m.DefaultPermissions, Events: m.DefaultEvents})
	req2 := onboarding.ResultRequest{State: s2, AppID: 1101, ClientID: "Iv1.abc", Slug: "leniva-ab-release", Outcome: "imported"}
	// Tokens are made here: the fixture's claim counter is not safe for concurrent use.
	tok1, tok2 := f.agentTok(agentSA), f.agentTok(agentSA)

	res := make(chan *core.BrokerError, 2)
	var wg sync.WaitGroup
	for tok, req := range map[string]onboarding.ResultRequest{tok1: req1, tok2: req2} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, be := f.svc.Result(ctx, tok, req)
			res <- be
		}()
	}
	wg.Wait()
	close(res)
	var wins, conflicts int
	for be := range res {
		switch {
		case be == nil:
			wins++
		case be.Status == 409 && be.Reason == core.ReasonAlreadyOnboarded:
			conflicts++
		default:
			t.Fatalf("unexpected result: %+v", be)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("%d winners and %d conflicts, want 1 and 1", wins, conflicts)
	}
	reg, ok, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if !ok || reg.Status != "registered" || reg.KeyRef != ref || (reg.AppID != 1100 && reg.AppID != 1101) {
		t.Fatalf("registration %+v", reg)
	}
}
