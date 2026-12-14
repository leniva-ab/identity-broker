package onboarding_test

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"net/url"
	"slices"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

// agentTok is a token the fake agent verifier reads as the identity sub.
func (f *fx) agentTok(sub string) string {
	return f.iss.Sign(f.claims(func(c map[string]any) { c["sub"] = sub }))
}

func (f *fx) claim(sub, state string) (onboarding.ClaimResponse, *core.BrokerError) {
	return f.svc.Claim(context.Background(), f.agentTok(sub), state)
}

func (f *fx) result(sub string, r onboarding.ResultRequest) *core.BrokerError {
	_, be := f.resultFull(sub, r)
	return be
}

func (f *fx) resultFull(sub string, r onboarding.ResultRequest) (onboarding.ResultResponse, *core.BrokerError) {
	return f.svc.Result(context.Background(), f.agentTok(sub), r)
}

// imported plays the agent: it puts k into the role's slot and returns the matching result request.
func (f *fx) imported(role, state string, appID int64, k *rsa.PrivateKey, ref string) onboarding.ResultRequest {
	f.t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.kc.Import(context.Background(), ref, der); err != nil {
		f.t.Fatal(err)
	}
	f.gh.TrustAppKey(appID, &k.PublicKey)
	m := f.bundle.Manifests[role]
	slug := "leniva-ab-" + role
	f.gh.SetApp(appID, core.AppInfo{ID: appID, OwnerID: ownerID, Slug: slug, ClientID: "Iv1.abc", Permissions: m.DefaultPermissions, Events: m.DefaultEvents})
	return onboarding.ResultRequest{State: state, AppID: appID, ClientID: "Iv1.abc", Slug: slug, Outcome: "imported"}
}

func wantDeny(t *testing.T, be *core.BrokerError, status int, r core.Reason) {
	t.Helper()
	if be == nil || be.Status != status || be.Reason != r || be.AuditID == "" {
		t.Fatalf("got %+v, want %d %s with audit id", be, status, r)
	}
}

func (f *fx) noRegistration(role string) {
	f.t.Helper()
	for _, r := range []string{role, core.PendingRole(role)} {
		if reg, ok, _ := f.st.GetRegistration(context.Background(), ownerID, r); ok {
			f.t.Fatalf("registration %s: %+v", r, reg)
		}
	}
}

func TestClaimReturnsManifest(t *testing.T) {
	f := newFx(t)
	ref := f.emptySlot("deps-approve")
	state := f.mustStart("deps-approve", false)

	got, be := f.claim(agentSA, state)
	if be != nil {
		t.Fatal(be)
	}
	m := f.bundle.Manifests["deps-approve"]
	if got.OwnerID != ownerID || got.OwnerLogin != "leniva-ab" || got.Role != "deps-approve" || got.Rotate ||
		got.KeyRef != ref || got.SecretName != config.SecretNameForKey(ref) || got.Enterprise != "" ||
		!mapsEqual(m.DefaultPermissions, got.Permissions) || !slices.Equal(got.Events, m.DefaultEvents) {
		t.Fatalf("claim %+v", got)
	}
	// The state moved to the claimed namespace: the page is gone, a second claim fails.
	if _, be := f.svc.Page(context.Background(), state); be == nil {
		t.Fatal("page served for a claimed state")
	}
}

func TestClaimNoSecretForNonWebhookRole(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	got, be := f.claim(agentSA, f.mustStart("release", false))
	if be != nil || got.SecretName != "" {
		t.Fatalf("claim %+v %v", got, be)
	}
}

func TestClaimWrongOwnerIdentity(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	state := f.mustStart("release", false)

	_, be := f.claim("intruder@p.iam.gserviceaccount.com", state)
	wantDeny(t, be, 403, core.ReasonAgentIdentityInvalid)
	_, be = f.svc.Claim(context.Background(), "not-a-token", state)
	wantDeny(t, be, 403, core.ReasonAgentIdentityInvalid)

	// The state survived both refusals.
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatalf("state was consumed by a refused claim: %v", be)
	}
}

func TestClaimReusedState(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	state := f.mustStart("release", false)
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	_, be := f.claim(agentSA, state)
	wantDeny(t, be, 400, core.ReasonBadRequest)
	_, be = f.claim(agentSA, "no-such-state")
	wantDeny(t, be, 400, core.ReasonBadRequest)
	// A claimed record cannot be claimed through its storage name.
	_, be = f.claim(agentSA, "claimed/"+state)
	wantDeny(t, be, 400, core.ReasonBadRequest)
}

func TestStartWithoutAgent(t *testing.T) {
	f := newFx(t)
	f.emptySlot("release")
	f.bundle.Owner.OnboardingAgent = nil
	_, be := f.start("release", false, nil)
	wantDeny(t, be, 400, core.ReasonBadRequest)
	if be.Matcher != "agent" {
		t.Fatalf("matcher %q", be.Matcher)
	}
}

func TestInstallerStartAndClaim(t *testing.T) {
	f := newFx(t)
	f.bundle.Manifests["installer"] = policy.Manifest{DefaultPermissions: map[string]string{"organization_administration": "write"}}
	ref := f.emptySlot("installer")
	u, be := f.start("installer", false, nil)
	if be != nil {
		t.Fatal(be)
	}
	pu, err := url.Parse(u)
	if err != nil || u != agentURL+"/import?state="+url.QueryEscape(pu.Query().Get("state")) || pu.Query().Get("state") == "" {
		t.Fatalf("installer url %q", u)
	}
	got, be := f.claim(agentSA, pu.Query().Get("state"))
	if be != nil || got.Enterprise != "example-enterprise" || got.KeyRef != ref || got.Role != "installer" {
		t.Fatalf("claim %+v %v", got, be)
	}
}

func TestResultRegisters(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("release")
	state := f.mustStart("release", false)
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	req := f.imported("release", state, 555, newKey(t, 0), ref)
	if be := f.result(agentSA, req); be != nil {
		t.Fatal(be)
	}
	reg, ok, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if !ok || reg.AppID != 555 || reg.Status != "registered" || reg.KeyRef != ref || reg.Slug != "leniva-ab-release" ||
		reg.ClientID != "Iv1.abc" || reg.OwnerID != ownerID {
		t.Fatalf("registration %+v ok=%v", reg, ok)
	}
	last := f.au.Records()[len(f.au.Records())-1]
	if last.Decision != "allow" || last.Kind != "onboarding" || last.Detail["app_id"] != int64(555) || last.Detail["state"] != state {
		t.Fatalf("audit %+v", last)
	}
}

func TestResultRejectsUnclaimedAndWrongIdentity(t *testing.T) {
	f := newFx(t)
	ref := f.emptySlot("release")
	state := f.mustStart("release", false)
	req := f.imported("release", state, 556, newKey(t, 0), ref)
	// Never claimed.
	wantDeny(t, f.result(agentSA, req), 400, core.ReasonBadRequest)
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	wantDeny(t, f.result("intruder@p.iam.gserviceaccount.com", req), 403, core.ReasonAgentIdentityInvalid)
	f.noRegistration("release")
	// The refused result did not use up the claimed state.
	if be := f.result(agentSA, req); be != nil {
		t.Fatalf("result after refused identity: %v", be)
	}
}

func (f *fx) tweakApp(appID int64, mut func(*core.AppInfo)) {
	m := f.bundle.Manifests["release"]
	info := core.AppInfo{ID: appID, OwnerID: ownerID, Slug: "leniva-ab-release", ClientID: "Iv1.abc", Permissions: m.DefaultPermissions, Events: m.DefaultEvents}
	mut(&info)
	f.gh.SetApp(appID, info)
}

func TestResultKeyAppMismatch(t *testing.T) {
	cases := map[string]func(f *fx, appID int64){
		"another app id":      func(f *fx, appID int64) { f.tweakApp(appID, func(i *core.AppInfo) { i.ID++ }) },
		"another slug":        func(f *fx, appID int64) { f.tweakApp(appID, func(i *core.AppInfo) { i.Slug = "other" }) },
		"another client id":   func(f *fx, appID int64) { f.tweakApp(appID, func(i *core.AppInfo) { i.ClientID = "Iv1.other" }) },
		"key not accepted":    func(f *fx, appID int64) { f.gh.TrustAppKey(appID, &newKey(f.t, 5).PublicKey) },
		"slot never imported": nil,
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			ref := f.emptySlot("release")
			state := f.mustStart("release", false)
			if _, be := f.claim(agentSA, state); be != nil {
				t.Fatal(be)
			}
			var req onboarding.ResultRequest
			if mut == nil {
				req = onboarding.ResultRequest{State: state, AppID: 557, ClientID: "Iv1.abc", Slug: "leniva-ab-release", Outcome: "imported"}
			} else {
				req = f.imported("release", state, 557, newKey(t, 0), ref)
				mut(f, 557)
			}
			wantDeny(t, f.result(agentSA, req), 400, core.ReasonKeyAppMismatch)
			f.noRegistration("release")
			last := f.au.Records()[len(f.au.Records())-1]
			if last.Decision != "deny" || last.Reason != string(core.ReasonKeyAppMismatch) || last.Detail["state"] != state || last.Detail["app_id"] != int64(557) {
				t.Fatalf("audit %+v", last)
			}
		})
	}
}

func TestResultManifestMismatch(t *testing.T) {
	mut := map[string]func(*core.AppInfo){
		"owner": func(i *core.AppInfo) { i.OwnerID++ },
		"permissions": func(i *core.AppInfo) {
			i.Permissions = core.Permissions{"contents": "write", "metadata": "read", "extra": "write"}
		},
		"events": func(i *core.AppInfo) { i.Events = append(slices.Clone(i.Events), "push") },
	}
	for name, m := range mut {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			ref := f.emptySlot("release")
			state := f.mustStart("release", false)
			if _, be := f.claim(agentSA, state); be != nil {
				t.Fatal(be)
			}
			req := f.imported("release", state, 558, newKey(t, 0), ref)
			f.tweakApp(558, m)
			wantDeny(t, f.result(agentSA, req), 400, core.ReasonManifestMismatch)
			f.noRegistration("release")
		})
	}
}

func TestResultFailureOutcomes(t *testing.T) {
	for _, outcome := range []string{"IMPORT_FAILED", "MANIFEST_MISMATCH", "KEY_APP_MISMATCH"} {
		t.Run(outcome, func(t *testing.T) {
			f := newFx(t)
			f.emptySlot("release")
			state := f.mustStart("release", false)
			if _, be := f.claim(agentSA, state); be != nil {
				t.Fatal(be)
			}
			req := onboarding.ResultRequest{State: state, AppID: 559, Outcome: outcome}
			if be := f.result(agentSA, req); be != nil {
				t.Fatal(be)
			}
			f.noRegistration("release")
			last := f.au.Records()[len(f.au.Records())-1]
			if last.Decision != "deny" || last.Reason != outcome || last.Detail["state"] != state || last.Detail["app_id"] != int64(559) {
				t.Fatalf("audit %+v", last)
			}
			wantDeny(t, f.result(agentSA, req), 400, core.ReasonBadRequest)
		})
	}
}

func TestResultBadRequest(t *testing.T) {
	f := newFx(t)
	ref := f.emptySlot("release")
	state := f.mustStart("release", false)
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	good := f.imported("release", state, 560, newKey(t, 0), ref)
	for name, mut := range map[string]func(*onboarding.ResultRequest){
		"outcome":   func(r *onboarding.ResultRequest) { r.Outcome = "done" },
		"app id":    func(r *onboarding.ResultRequest) { r.AppID = 0 },
		"slug":      func(r *onboarding.ResultRequest) { r.Slug = "" },
		"client id": func(r *onboarding.ResultRequest) { r.ClientID = "" },
	} {
		bad := good
		mut(&bad)
		wantDeny(t, f.result(agentSA, bad), 400, core.ReasonBadRequest)
		_ = name
	}
	// None of the malformed results consumed the claimed state.
	if be := f.result(agentSA, good); be != nil {
		t.Fatal(be)
	}
}

func TestResultReplay(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	ref := f.emptySlot("release")
	state := f.mustStart("release", false)
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	req := f.imported("release", state, 561, newKey(t, 0), ref)
	if be := f.result(agentSA, req); be != nil {
		t.Fatal(be)
	}
	before, _, _ := f.st.GetRegistration(ctx, ownerID, "release")
	other := req
	other.AppID, other.ClientID = 562, "Iv1.other"
	wantDeny(t, f.result(agentSA, other), 400, core.ReasonBadRequest)
	wantDeny(t, f.result(agentSA, req), 400, core.ReasonBadRequest)
	if after, _, _ := f.st.GetRegistration(ctx, ownerID, "release"); after != before {
		t.Fatalf("registration changed: %+v -> %+v", before, after)
	}
}

func TestResultRotationPending(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	normal := f.emptySlot("release")
	f.kc.Create(normal + "-next")
	liveState := f.mustStart("release", false)
	if _, be := f.claim(agentSA, liveState); be != nil {
		t.Fatal(be)
	}
	if be := f.result(agentSA, f.imported("release", liveState, 700, newKey(t, 0), normal)); be != nil {
		t.Fatal(be)
	}

	state := f.mustStart("release", true)
	got, be := f.claim(agentSA, state)
	if be != nil || !got.Rotate || got.KeyRef != normal+"-next" {
		t.Fatalf("claim %+v %v", got, be)
	}
	if be := f.result(agentSA, f.imported("release", state, 701, newKey(t, 1), got.KeyRef)); be != nil {
		t.Fatal(be)
	}
	live, _, _ := f.st.GetRegistration(ctx, ownerID, "release")
	if live.AppID != 700 || live.Status != "registered" || live.KeyRef != normal {
		t.Fatalf("live %+v", live)
	}
	pend, ok, _ := f.st.GetRegistration(ctx, ownerID, "release@next")
	if !ok || pend.AppID != 701 || pend.Status != "pending" || pend.KeyRef != normal+"-next" {
		t.Fatalf("pending %+v ok=%v", pend, ok)
	}
}

func TestResultInstallerSkipsOwnerMatch(t *testing.T) {
	f := newFx(t)
	f.bundle.Manifests["installer"] = policy.Manifest{DefaultPermissions: map[string]string{"organization_administration": "write"}}
	ref := f.emptySlot("installer")
	u, be := f.start("installer", false, nil)
	if be != nil {
		t.Fatal(be)
	}
	pu, _ := url.Parse(u)
	state := pu.Query().Get("state")
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	k := newKey(t, 0)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := f.kc.Import(context.Background(), ref, der); err != nil {
		t.Fatal(err)
	}
	f.gh.TrustAppKey(900, &k.PublicKey)
	// The enterprise-owned App reports no manifest facts: only its identity and key are checked.
	f.gh.SetApp(900, core.AppInfo{ID: 900, Slug: "ent-installer", ClientID: "Iv1.inst", OwnerType: "Enterprise", OwnerSlug: "example-enterprise"})
	req := onboarding.ResultRequest{State: state, AppID: 900, ClientID: "Iv1.inst", Slug: "ent-installer", Outcome: "imported"}
	if be := f.result(agentSA, req); be != nil {
		t.Fatal(be)
	}
	if reg, ok, _ := f.st.GetRegistration(context.Background(), ownerID, "installer"); !ok || reg.AppID != 900 || reg.Status != "registered" {
		t.Fatalf("registration %+v ok=%v", reg, ok)
	}
}

// The broker, not the agent, decides which enterprise owns the installer App.
func TestResultInstallerWrongEnterprise(t *testing.T) {
	for name, info := range map[string]core.AppInfo{
		"other enterprise": {OwnerType: "Enterprise", OwnerSlug: "other-enterprise"},
		"organization":     {OwnerType: "Organization", OwnerID: ownerID},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			ref := f.emptySlot("installer")
			u, be := f.start("installer", false, nil)
			if be != nil {
				t.Fatal(be)
			}
			pu, _ := url.Parse(u)
			state := pu.Query().Get("state")
			if _, be := f.claim(agentSA, state); be != nil {
				t.Fatal(be)
			}
			k := newKey(t, 0)
			der, _ := x509.MarshalPKCS8PrivateKey(k)
			if err := f.kc.Import(context.Background(), ref, der); err != nil {
				t.Fatal(err)
			}
			f.gh.TrustAppKey(901, &k.PublicKey)
			info.ID, info.Slug, info.ClientID = 901, "ent-installer", "Iv1.inst"
			f.gh.SetApp(901, info)
			req := onboarding.ResultRequest{State: state, AppID: 901, ClientID: "Iv1.inst", Slug: "ent-installer", Outcome: "imported"}
			wantDeny(t, f.result(agentSA, req), 400, core.ReasonManifestMismatch)
			f.noRegistration("installer")
		})
	}
}

func TestInstallerStartWithoutEnterprise(t *testing.T) {
	f := newFx(t)
	f.bundle.Owner.Enterprise = ""
	f.emptySlot("installer")
	rec := &putRecorder{StateStore: f.st}
	f.store = rec
	f.build()
	_, be := f.start("installer", false, nil)
	wantDeny(t, be, 400, core.ReasonBadRequest)
	if be.Matcher != "enterprise" {
		t.Fatalf("matcher %q", be.Matcher)
	}
	if rec.puts != 0 {
		t.Fatalf("%d onboarding states stored", rec.puts)
	}
}

// putRecorder counts the onboarding states stored through it.
type putRecorder struct {
	core.StateStore
	puts int
}

func (p *putRecorder) PutOnboardingState(ctx context.Context, s core.OnboardingState) error {
	p.puts++
	return p.StateStore.PutOnboardingState(ctx, s)
}

// Another owner's registered agent is a valid agent, but not for this owner's state.
func TestClaimOtherOwnersRegisteredAgent(t *testing.T) {
	f := newFx(t)
	other := *f.bundle
	other.Owner.OnboardingAgent = &policy.OnboardingAgent{
		URL: "https://agent.other.test", Identity: policy.AgentIdentity{GCPServiceAccount: "other-agent@q.iam.gserviceaccount.com"},
	}
	f.others = map[int64]*policy.Bundle{ownerID + 1: &other}
	f.build()
	f.emptySlot("release")
	state := f.mustStart("release", false)

	_, be := f.claim("other-agent@q.iam.gserviceaccount.com", state)
	wantDeny(t, be, 403, core.ReasonAgentIdentityInvalid)
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatalf("state was consumed by the other owner's agent: %v", be)
	}
}
