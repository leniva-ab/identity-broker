package onboarding_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html"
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

func pkcs1PEM(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}

func pkcs8PEM(t *testing.T, k *rsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type failImport struct {
	core.KeyCustody
	err error
}

func (f failImport) Import(context.Context, string, []byte) error { return f.err }

// recordSCM counts conversions and keeps the buffers it handed out so tests can check they are wiped.
type recordSCM struct {
	core.SCM
	mu    sync.Mutex
	calls int
	last  core.Conversion
	err   error
}

func (r *recordSCM) ConvertManifest(ctx context.Context, code string) (core.Conversion, error) {
	r.mu.Lock()
	r.calls++
	err := r.err
	r.mu.Unlock()
	if err != nil {
		return core.Conversion{}, err
	}
	c, err := r.SCM.ConvertManifest(ctx, code)
	r.mu.Lock()
	r.last = c
	r.mu.Unlock()
	return c, err
}

type fx struct {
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
	scm    *recordSCM
	svc    *onboarding.Service
	seq    atomic.Int64
	custo  core.KeyCustody
	d      core.SecretStore
	// stOverride replaces the store the service sees.
	stOverride core.StateStore
}

func newFx(t *testing.T) *fx {
	t.Helper()
	f := &fx{t: t, now: epoch}
	f.iss = oidc.NewIssuer(t)
	f.gh = fakegh.New(t)
	f.kc = fake.New()
	f.custo = f.kc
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
	f.scm = &recordSCM{SCM: scmgh.New(f.gh.URL, http.DefaultClient)}
	f.build()
	return f
}

func (f *fx) stateStore() core.StateStore {
	if f.stOverride != nil {
		return f.stOverride
	}
	return f.st
}

func (f *fx) secrets() core.SecretStore {
	if f.d != nil {
		return f.d
	}
	return f.sec
}

func (f *fx) build() {
	v := idgh.NewVerifier(idgh.VerifierOptions{
		Issuer: f.iss.URL, Audience: audience, JWKSURL: f.iss.JWKSURL,
		HTTPClient: http.DefaultClient, Now: func() time.Time { return f.now },
	})
	f.svc = onboarding.New(onboarding.Deps{
		Verifier: v, Agent: agentid.NewFake(v), Bundles: map[int64]*policy.Bundle{ownerID: f.bundle}, Config: f.cfg,
		Custody: f.custo, Store: f.stateStore(), Audit: f.au, SCM: f.scm, Secrets: f.secrets(),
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

func (f *fx) conversion(role string, appID int64, k *rsa.PrivateKey, pemBytes []byte) core.Conversion {
	m := f.bundle.Manifests[role]
	perms := core.Permissions{}
	for k, v := range m.DefaultPermissions {
		perms[k] = v
	}
	c := core.Conversion{
		AppID: appID, OwnerID: ownerID, OwnerLogin: "leniva-ab", Slug: "leniva-ab-" + role,
		ClientID: "Iv1." + randHex(8), PEM: pemBytes, ClientSecret: []byte("cs-" + randHex(16)),
		Permissions: perms, Events: slices.Clone(m.DefaultEvents),
	}
	if policy.WebhookRole(role) {
		c.WebhookSecret = []byte("wh-" + randHex(16))
	}
	return c
}

// setConv registers a conversion code and returns the code.
func (f *fx) setConv(c core.Conversion) string {
	code := "code-" + randHex(8)
	f.gh.SetConversion(code, c)
	return code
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

// onboard runs start+callback for a role with a fresh App and returns the conversion used.
func (f *fx) onboard(role string, appID int64, ki int) (core.Conversion, string) {
	f.t.Helper()
	state := f.mustStart(role, false)
	k := newKey(f.t, ki)
	c := f.conversion(role, appID, k, pkcs1PEM(k))
	code := f.setConv(c)
	if be := f.svc.Callback(context.Background(), code, state); be != nil {
		f.t.Fatalf("callback: %v", be)
	}
	return c, state
}

func TestOnboardingHappyPath(t *testing.T) {
	f := newFx(t)
	ref := f.emptySlot("release")
	state := f.mustStart("release", false)

	page, be := f.svc.Page(context.Background(), state)
	if be != nil || !strings.Contains(string(page), "https://github.com/organizations/leniva-ab/settings/apps/new?state="+state) {
		t.Fatalf("page: %v %s", be, page)
	}

	k := newKey(t, 0)
	c := f.conversion("release", 555, k, pkcs1PEM(k))
	code := f.setConv(c)
	if be := f.svc.Callback(context.Background(), code, state); be != nil {
		t.Fatalf("callback: %v", be)
	}

	reg, ok, err := f.st.GetRegistration(context.Background(), ownerID, "release")
	if err != nil || !ok {
		t.Fatalf("registration: %v %v", ok, err)
	}
	if reg.AppID != 555 || reg.Status != "registered" || reg.KeyRef != ref || reg.Slug != "leniva-ab-release" || reg.ClientID != c.ClientID || reg.Role != "release" || reg.OwnerID != ownerID {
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

	var kinds []string
	for _, r := range f.au.Records() {
		kinds = append(kinds, r.Kind+"/"+r.Decision)
	}
	if !slices.Equal(kinds, []string{"onboarding/allow", "onboarding/allow"}) {
		t.Fatalf("audit kinds %v", kinds)
	}
	last := f.au.Records()[1]
	if last.Detail["app_id"] != int64(555) || last.Detail["key_ref"] != ref || last.OwnerID != ownerID || last.Role != "release" {
		t.Fatalf("callback audit %+v", last)
	}
}

func TestOnboardingAcceptsPKCS8PEM(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	state := f.mustStart("release", false)
	k := newKey(t, 0)
	code := f.setConv(f.conversion("release", 556, k, pkcs8PEM(t, k)))
	if be := f.svc.Callback(context.Background(), code, state); be != nil {
		t.Fatalf("callback: %v", be)
	}
}

func TestOnboardingRejectsBadKeys(t *testing.T) {
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"not pem":    []byte("not a pem"),
		"rsa 1024":   pkcs1PEM(small),
		"wrong type": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	}
	for name, pemBytes := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			ref := f.emptySlot("release")
			state := f.mustStart("release", false)
			code := f.setConv(f.conversion("release", 557, nil, pemBytes))
			be := f.svc.Callback(context.Background(), code, state)
			if be == nil || be.Reason != core.ReasonKMSUnavailable || be.Status != 503 {
				t.Fatalf("err %v", be)
			}
			if ks, _ := f.kc.Describe(context.Background(), ref); ks != core.KeyEmpty {
				t.Fatalf("key state %v", ks)
			}
			reg, ok, _ := f.st.GetRegistration(context.Background(), ownerID, "release")
			if !ok || reg.Status != "IMPORT_FAILED" {
				t.Fatalf("registration %+v ok=%v", reg, ok)
			}
		})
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
		if _, be := f.start("release", false, func(c map[string]any) { c["environment"] = "whatever" }); be != nil {
			t.Fatalf("matching actor: %v", be)
		}
		_, be := f.start("release", false, func(c map[string]any) { c["actor_id"] = "43" })
		if be == nil || be.Reason != core.ReasonNoMatchingRule || be.Matcher != "anchor" {
			t.Fatalf("wrong actor: %+v", be)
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
	code := f.setConv(f.conversion("release", 701, k, pkcs1PEM(k)))
	if be := f.svc.Callback(ctx, code, state); be != nil {
		t.Fatalf("callback: %v", be)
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
	code = f.setConv(f.conversion("release", 702, k, pkcs1PEM(k)))
	if be := f.svc.Callback(ctx, code, state); be != nil {
		t.Fatalf("second callback: %v", be)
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
	if be := f.promote("nope"); be == nil || be.Reason != core.ReasonUnknownRole {
		t.Fatalf("unknown role: %+v", be)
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

// Two callbacks into one slot: the loser must write nothing and must not record a failure
// over the winner.
func TestConcurrentCallbacksOneWinner(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("deps-approve")
	s1 := f.mustStart("deps-approve", false)
	s2 := f.mustStart("deps-approve", false)

	bs := &barrierStore{StateStore: f.st, release: make(chan struct{})}
	cs := &countSecrets{SecretStore: f.sec}
	f.stOverride, f.d = bs, cs
	f.build()
	bs.armed.Store(true)

	k := newKey(t, 0)
	c1 := f.setConv(f.conversion("deps-approve", 1100, k, pkcs1PEM(k)))
	c2 := f.setConv(f.conversion("deps-approve", 1101, k, pkcs1PEM(k)))
	res := make(chan *core.BrokerError, 2)
	go func() { res <- f.svc.Callback(ctx, c1, s1) }()
	go func() { res <- f.svc.Callback(ctx, c2, s2) }()
	a, b := <-res, <-res
	if (a == nil) == (b == nil) {
		t.Fatalf("want exactly one winner: %v / %v", a, b)
	}
	loser := a
	if loser == nil {
		loser = b
	}
	if loser.Status != 409 || loser.Reason != core.ReasonAlreadyOnboarded {
		t.Fatalf("loser: %+v", loser)
	}
	if n := cs.puts.Load(); n != 1 {
		t.Fatalf("secret writes = %d, want 1", n)
	}
	reg, ok, _ := f.st.GetRegistration(ctx, ownerID, "deps-approve")
	if !ok || reg.Status != "registered" || reg.KeyRef != ref {
		t.Fatalf("registration %+v ok=%v", reg, ok)
	}
}

// barrierStore holds the slot reservation of each callback until two arrived, so both
// callbacks reach the slot at the same moment.
type barrierStore struct {
	core.StateStore
	armed   atomic.Bool
	n       atomic.Int32
	release chan struct{}
}

func (b *barrierStore) Reserve(ctx context.Context, kind, key string, exp time.Time) (bool, error) {
	if kind == "onboarding-slot" && b.armed.Load() {
		if b.n.Add(1) == 2 {
			close(b.release)
		}
		<-b.release
	}
	return b.StateStore.Reserve(ctx, kind, key, exp)
}

type countSecrets struct {
	core.SecretStore
	puts atomic.Int32
}

func (c *countSecrets) Put(ctx context.Context, name string, v []byte) error {
	c.puts.Add(1)
	return c.SecretStore.Put(ctx, name, v)
}

func TestSecondStartCannotClobberFirstRegistration(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("release")
	s1 := f.mustStart("release", false)
	s2 := f.mustStart("release", false)
	k := newKey(t, 0)
	if be := f.svc.Callback(ctx, f.setConv(f.conversion("release", 1000, k, pkcs1PEM(k))), s1); be != nil {
		t.Fatal(be)
	}
	be := f.svc.Callback(ctx, f.setConv(f.conversion("release", 1001, k, pkcs1PEM(k))), s2)
	if be == nil || be.Status != 409 || be.Reason != core.ReasonAlreadyOnboarded {
		t.Fatalf("second callback: %+v", be)
	}
	reg, _, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if reg.AppID != 1000 || reg.Status != "registered" || reg.KeyRef != ref {
		t.Fatalf("first registration damaged: %+v", reg)
	}

	// Even a failing import must not downgrade a registered App.
	f.custo = failImport{KeyCustody: f.kc, err: errors.New("kms down")}
	f.build()
	f.kc.Create(ref + "-next")
	s3 := f.mustStart("release", true)
	be = f.svc.Callback(ctx, f.setConv(f.conversion("release", 1002, k, pkcs1PEM(k))), s3)
	if be == nil || be.Reason != core.ReasonKMSUnavailable {
		t.Fatalf("err %+v", be)
	}
	if reg, _, _ := f.st.GetRegistration(ctx, ownerID, "release"); reg.AppID != 1000 || reg.Status != "registered" {
		t.Fatalf("registered App downgraded: %+v", reg)
	}
}

type failSecrets struct{ core.SecretStore }

func (failSecrets) Put(context.Context, string, []byte) error { return errors.New("secret store down") }

func TestSecretFailureLeavesSlotEmpty(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("deps-approve")
	f.d = failSecrets{f.sec}
	f.build()
	state := f.mustStart("deps-approve", false)
	k := newKey(t, 0)
	be := f.svc.Callback(ctx, f.setConv(f.conversion("deps-approve", 1010, k, pkcs1PEM(k))), state)
	if be == nil || be.Status != 503 || be.Reason != core.ReasonStoreUnavailable {
		t.Fatalf("err %+v", be)
	}
	if ks, _ := f.kc.Describe(ctx, ref); ks != core.KeyEmpty {
		t.Fatalf("slot %v, want empty", ks)
	}
	if _, ok, _ := f.st.GetRegistration(ctx, ownerID, "deps-approve"); ok {
		t.Fatal("registration written")
	}
	f.d = nil
	f.build()
	if _, be := f.start("deps-approve", false, nil); be != nil {
		t.Fatalf("retry: %v", be)
	}
}

func TestRotationKeepsLiveWebhookSecret(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	base := f.emptySlot("deps-approve")
	old, _ := f.onboard("deps-approve", 1020, 0)
	f.kc.Create(base + "-next")
	state := f.mustStart("deps-approve", true)
	k := newKey(t, 1)
	c := f.conversion("deps-approve", 1021, k, pkcs1PEM(k))
	want := string(c.WebhookSecret)
	if be := f.svc.Callback(ctx, f.setConv(c), state); be != nil {
		t.Fatal(be)
	}
	got, err := f.sec.Get(ctx, config.SecretNameForKey(base))
	if err != nil || string(got) != string(old.WebhookSecret) {
		t.Fatalf("live secret changed: %v", err)
	}
	if config.SecretNameForKey(base) != config.SecretNameForKey(f.ref("deps-approve")) {
		t.Fatal("base slot name must equal SecretName")
	}
	gotNext, err := f.sec.Get(ctx, config.SecretNameForKey(base+"-next"))
	if err != nil || string(gotNext) != want {
		t.Fatalf("next secret: %v", err)
	}
}

func TestRotationImportFailureKeepsLiveRegistration(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	normal := f.emptySlot("release")
	f.onboard("release", 710, 0)
	f.kc.Create(normal + "-next")
	f.custo = failImport{KeyCustody: f.kc, err: errors.New("kms down")}
	f.build()

	state := f.mustStart("release", true)
	k := newKey(t, 1)
	code := f.setConv(f.conversion("release", 711, k, pkcs1PEM(k)))
	be := f.svc.Callback(ctx, code, state)
	if be == nil || be.Reason != core.ReasonKMSUnavailable {
		t.Fatalf("err %+v", be)
	}
	reg, _, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if reg.AppID != 710 || reg.Status != "registered" {
		t.Fatalf("live registration was overwritten: %+v", reg)
	}
}

func TestStateReuseExpiredMissing(t *testing.T) {
	ctx := context.Background()

	t.Run("reuse", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		state := f.mustStart("release", false)
		k := newKey(t, 0)
		code := f.setConv(f.conversion("release", 800, k, pkcs1PEM(k)))
		if be := f.svc.Callback(ctx, code, state); be != nil {
			t.Fatal(be)
		}
		calls := f.scm.calls
		be := f.svc.Callback(ctx, f.setConv(f.conversion("release", 801, k, pkcs1PEM(k))), state)
		if be == nil || be.Status != 400 || be.Reason != core.ReasonBadRequest || be.AuditID == "" {
			t.Fatalf("reuse: %+v", be)
		}
		if f.scm.calls != calls {
			t.Fatal("a reused state must not reach the conversion")
		}
	})
	t.Run("expired", func(t *testing.T) {
		f := newFx(t)
		f.emptySlot("release")
		state := f.mustStart("release", false)
		f.now = f.now.Add(10*time.Minute + time.Second)
		be := f.svc.Callback(ctx, "any", state)
		if be == nil || be.Status != 400 || be.Reason != core.ReasonBadRequest {
			t.Fatalf("expired: %+v", be)
		}
		if f.scm.calls != 0 {
			t.Fatal("an expired state must not reach the conversion")
		}
		if _, be := f.svc.Page(ctx, state); be == nil || be.Status != 400 {
			t.Fatalf("expired page: %+v", be)
		}
	})
	t.Run("missing", func(t *testing.T) {
		f := newFx(t)
		be := f.svc.Callback(ctx, "any", "no-such-state")
		if be == nil || be.Status != 400 || be.Reason != core.ReasonBadRequest || f.scm.calls != 0 {
			t.Fatalf("missing: %+v calls=%d", be, f.scm.calls)
		}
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
	k := newKey(t, 0)
	code := f.setConv(f.conversion("release", 810, k, pkcs1PEM(k)))
	if be := f.svc.Callback(ctx, code, state); be != nil {
		t.Fatalf("callback after page loads: %v", be)
	}
}

func TestConversionMismatch(t *testing.T) {
	cases := map[string]func(*core.Conversion){
		"owner":            func(c *core.Conversion) { c.OwnerID = 777 },
		"extra permission": func(c *core.Conversion) { c.Permissions["administration"] = "write" },
		"changed level": func(c *core.Conversion) {
			for k, v := range c.Permissions {
				c.Permissions[k] = map[string]string{"read": "write", "write": "read"}[v]
				break
			}
		},
		"dropped permission": func(c *core.Conversion) {
			for k := range c.Permissions {
				delete(c.Permissions, k)
				break
			}
		},
		"extra event": func(c *core.Conversion) { c.Events = append(c.Events, "push") },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			ref := f.emptySlot("release")
			state := f.mustStart("release", false)
			k := newKey(t, 0)
			c := f.conversion("release", 900, k, pkcs1PEM(k))
			mut(&c)
			be := f.svc.Callback(context.Background(), f.setConv(c), state)
			if be == nil || be.Status != 400 || be.Reason != core.ReasonOnboardingMismatch || be.AuditID == "" {
				t.Fatalf("err %+v", be)
			}
			if ks, _ := f.kc.Describe(context.Background(), ref); ks != core.KeyEmpty {
				t.Fatalf("key imported on mismatch: %v", ks)
			}
			if _, ok, _ := f.st.GetRegistration(context.Background(), ownerID, "release"); ok {
				t.Fatal("registration stored on mismatch")
			}
			recs := f.au.Records()
			if r := recs[len(recs)-1]; r.Kind != "onboarding" || r.Decision != "deny" || r.Reason != string(core.ReasonOnboardingMismatch) {
				t.Fatalf("audit %+v", r)
			}
		})
	}
}

func TestImportFailedRecorded(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("release")
	f.custo = failImport{KeyCustody: f.kc, err: errors.New("kms exploded")}
	f.build()
	state := f.mustStart("release", false)
	k := newKey(t, 0)
	be := f.svc.Callback(ctx, f.setConv(f.conversion("release", 910, k, pkcs1PEM(k))), state)
	if be == nil || be.Status != 503 || be.Reason != core.ReasonKMSUnavailable || be.AuditID == "" {
		t.Fatalf("err %+v", be)
	}
	reg, ok, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if !ok || reg.Status != "IMPORT_FAILED" || reg.AppID != 910 || reg.KeyRef != ref {
		t.Fatalf("registration %+v ok=%v", reg, ok)
	}
	recs := f.au.Records()
	if r := recs[len(recs)-1]; r.Kind != "onboarding" || r.Decision != "deny" || r.Reason != string(core.ReasonKMSUnavailable) {
		t.Fatalf("audit %+v", r)
	}
	// IMPORT_FAILED leaves the slot empty, so the operator can run onboarding again.
	f.custo = f.kc
	f.build()
	if _, be := f.start("release", false, nil); be != nil {
		t.Fatalf("retry after failed import: %v", be)
	}
}

func TestWebhookSecretStoredOnlyForWebhookRoles(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.emptySlot("release")
	f.emptySlot("deps-approve")

	rel, _ := f.onboard("release", 920, 0)
	if _, err := f.sec.Get(ctx, config.SecretNameForKey(f.ref("release"))); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("non-webhook role stored a secret: %v", err)
	}
	if len(rel.WebhookSecret) != 0 {
		t.Fatal("fixture: non-webhook conversion carries a secret")
	}

	dep, _ := f.onboard("deps-approve", 921, 1)
	got, err := f.sec.Get(ctx, config.SecretNameForKey(f.ref("deps-approve")))
	if err != nil || string(got) != string(dep.WebhookSecret) {
		t.Fatalf("webhook secret not stored: %v", err)
	}
	if len(got) == 0 || allZero(got) {
		t.Fatal("stored webhook secret is empty or wiped")
	}
}

func TestWebhookSecretValueRoundTrip(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.emptySlot("deps-approve")
	state := f.mustStart("deps-approve", false)
	k := newKey(t, 0)
	c := f.conversion("deps-approve", 930, k, pkcs1PEM(k))
	want := string(c.WebhookSecret)
	if be := f.svc.Callback(ctx, f.setConv(c), state); be != nil {
		t.Fatal(be)
	}
	got, err := f.sec.Get(ctx, config.SecretNameForKey(f.ref("deps-approve")))
	if err != nil || string(got) != want {
		t.Fatalf("stored secret mismatch: %v", err)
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

func TestSCMErrorIs503(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	state := f.mustStart("release", false)
	f.scm.err = errors.New("boom")
	be := f.svc.Callback(context.Background(), "c", state)
	if be == nil || be.Status != 503 || be.Reason != core.ReasonSCMUnavailable || be.AuditID == "" {
		t.Fatalf("err %+v", be)
	}
}

func TestSecretBuffersWiped(t *testing.T) {
	f := newFx(t)
	f.emptySlot("deps-approve")
	state := f.mustStart("deps-approve", false)
	k := newKey(t, 0)
	c := f.conversion("deps-approve", 940, k, pkcs1PEM(k))
	if be := f.svc.Callback(context.Background(), f.setConv(c), state); be != nil {
		t.Fatal(be)
	}
	last := f.scm.last
	for name, b := range map[string][]byte{"pem": last.PEM, "webhook secret": last.WebhookSecret, "client secret": last.ClientSecret} {
		if len(b) == 0 {
			t.Fatalf("%s: fixture empty", name)
		}
		if !allZero(b) {
			t.Errorf("%s not zeroed", name)
		}
	}
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// TestNoKeyMaterialInAuditOrErrors is A-13: nothing secret reaches audit, errors or HTML.
func TestNoKeyMaterialInAuditOrErrors(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.emptySlot("deps-approve")
	f.emptySlot("release")

	var errs []error
	var pages [][]byte
	var secretsSeen []string
	note := func(be *core.BrokerError) {
		if be != nil {
			errs = append(errs, be, fmt.Errorf("%w", be))
		}
	}

	// Success path with a webhook role.
	state := f.mustStart("deps-approve", false)
	page, be := f.svc.Page(ctx, state)
	note(be)
	pages = append(pages, page)
	k := newKey(t, 0)
	c := f.conversion("deps-approve", 950, k, pkcs1PEM(k))
	secretsSeen = append(secretsSeen, string(c.WebhookSecret), string(c.ClientSecret))
	code := f.setConv(c)
	note(f.svc.Callback(ctx, code, state))

	// Mismatch path.
	st2 := f.mustStart("release", false)
	c2 := f.conversion("release", 951, k, pkcs1PEM(k))
	c2.OwnerID = 1
	secretsSeen = append(secretsSeen, string(c2.ClientSecret))
	note(f.svc.Callback(ctx, f.setConv(c2), st2))

	// Import failure path.
	f.custo = failImport{KeyCustody: f.kc, err: errors.New("import refused")}
	f.build()
	f.kc.Create(f.ref("reader"))
	st3 := f.mustStart("reader", false)
	c3 := f.conversion("reader", 952, k, pkcs1PEM(k))
	secretsSeen = append(secretsSeen, string(c3.ClientSecret))
	code3 := f.setConv(c3)
	note(f.svc.Callback(ctx, code3, st3))

	// Replay of the first state.
	note(f.svc.Callback(ctx, code, state))

	blob, err := json.Marshal(f.au.Records())
	if err != nil {
		t.Fatal(err)
	}
	all := string(blob)
	for _, e := range errs {
		all += "\n" + e.Error()
	}
	for _, p := range pages {
		all += "\n" + string(p)
	}
	all += "\n" + code + "\n"
	for _, s := range secretsSeen {
		if s == "" {
			t.Fatal("fixture secret empty")
		}
		if strings.Contains(all, s) {
			t.Errorf("secret %q leaked", s[:6])
		}
	}
	if strings.Contains(all, "PRIVATE KEY") || strings.Contains(all, "BEGIN ") {
		t.Error("PEM marker leaked")
	}
	for _, r := range f.au.Records() {
		if strings.Contains(fmt.Sprint(r.Detail), code3) || strings.Contains(fmt.Sprint(r.Detail), code) {
			t.Error("manifest code in audit")
		}
	}
	if len(f.au.Records()) == 0 {
		t.Fatal("no audit records")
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
