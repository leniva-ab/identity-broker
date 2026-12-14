package onboarding_test

import (
	"context"
	"crypto/x509"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	enterprise     = "example-enterprise"
	installerApp   = int64(900)
	installerInst  = int64(5000)
	installerKeyIx = 5
)

// withInstaller registers the hand-made installer App the way a verified installer result does,
// with an installation on the enterprise.
func (f *fx) withInstaller() {
	f.t.Helper()
	f.bundle.Policies["installer"] = policy.RolePolicy{Role: "installer"}
	ref := f.emptySlot("installer")
	k := newKey(f.t, installerKeyIx)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.kc.Import(context.Background(), ref, der); err != nil {
		f.t.Fatal(err)
	}
	f.gh.TrustAppKey(installerApp, &k.PublicKey)
	f.gh.AddEnterpriseInstallation(installerApp, installerInst, enterprise)
	f.gh.SetAccessibleRepos(enterprise, "leniva-ab", []core.Repo{
		{ID: policyRep, Name: "identity-broker-policy"}, {ID: 2000001, Name: "org-config"},
		{ID: 2000002, Name: "platform-app"}, {ID: 2000010, Name: "service-a"},
	})
	if err := f.st.PutRegistration(context.Background(), core.Registration{
		OwnerID: ownerID, Role: "installer", AppID: installerApp, ClientID: "Iv1.inst", Slug: "ent-installer", KeyRef: ref, Status: "registered",
	}); err != nil {
		f.t.Fatal(err)
	}
}

// registerViaResult plays start, claim and an imported result for role and returns the broker's answer.
func (f *fx) registerViaResult(role string, appID int64, ki int, rotate bool) onboarding.ResultResponse {
	f.t.Helper()
	ref := f.ref(role)
	if rotate {
		ref += "-next"
		f.kc.Create(ref)
	} else {
		f.emptySlot(role)
	}
	state := f.mustStart(role, rotate)
	if _, be := f.claim(agentSA, state); be != nil {
		f.t.Fatal(be)
	}
	resp, be := f.resultFull(agentSA, f.imported(role, state, appID, newKey(f.t, ki), ref))
	if be != nil {
		f.t.Fatal(be)
	}
	return resp
}

func (f *fx) installRecords() []core.AuditRecord {
	var out []core.AuditRecord
	for _, r := range f.au.Records() {
		if r.Kind == "onboarding" && (r.Detail["event"] == "install" || r.Detail["event"] == "install_url") {
			out = append(out, r)
		}
	}
	return out
}

// A-39: with an installer, a new registration is installed on exactly the rule targets.
func TestInstallAfterRegister(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	resp := f.registerViaResult("pr-author", 1200, 0, false)

	got := f.gh.EnterpriseCalls()
	if len(got) != 1 || got[0].Method != "POST" || got[0].Enterprise != enterprise || got[0].Org != "leniva-ab" ||
		got[0].ClientID != "Iv1.abc" || got[0].Selection != "selected" || !slices.Equal(got[0].Repositories, []string{"platform-app"}) {
		t.Fatalf("calls %+v", got)
	}
	if resp.InstallURL != "" || len(resp.Repositories) != 0 {
		t.Fatalf("an installed App needs no manual install: %+v", resp)
	}
	for _, tok := range f.gh.IssuedTokens() {
		if f.gh.TokenValid(tok) {
			t.Fatalf("installer token %s was not revoked", tok)
		}
	}
	recs := f.installRecords()
	if len(recs) != 1 || recs[0].Decision != "allow" || recs[0].Role != "pr-author" ||
		recs[0].Detail["installation_id"] != got[0].InstallationID ||
		!slices.Equal(recs[0].Detail["repositories"].([]string), []string{"platform-app"}) {
		t.Fatalf("audit %+v", recs)
	}
}

// Review Focus 5: no target, no call, and the audit says so.
func TestInstallNoTargets(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	// reader targets owner-repositories and the organization has no repository besides the control ones.
	f.gh.SetAccessibleRepos(enterprise, "leniva-ab", []core.Repo{{ID: policyRep, Name: "identity-broker-policy"}})
	resp := f.registerViaResult("reader", 1201, 0, false)
	if n := len(f.gh.EnterpriseCalls()); n != 0 {
		t.Fatalf("%d install calls, want none", n)
	}
	if resp.InstallURL != "" || len(resp.Repositories) != 0 {
		t.Fatalf("response %+v", resp)
	}
	recs := f.installRecords()
	if len(recs) != 1 || recs[0].Detail["installer"] != "no targets" || recs[0].Decision != "none" {
		t.Fatalf("audit %+v", recs)
	}
}

// A-40: without an installer the done page gets the install URL and the repositories.
func TestNoInstallerReturnsInstallURL(t *testing.T) {
	f := newFx(t)
	resp := f.registerViaResult("pr-author", 1202, 0, false)
	if resp.InstallURL != "https://github.com/apps/leniva-ab-pr-author/installations/new" ||
		!slices.Equal(resp.Repositories, []string{"platform-app"}) {
		t.Fatalf("response %+v", resp)
	}
	if !strings.Contains(resp.Note, "verify them before installing") || strings.Contains(resp.Note, "all repositories") {
		t.Fatalf("note %q", resp.Note)
	}
	recs := f.installRecords()
	if len(recs) != 1 || recs[0].Detail["event"] != "install_url" || recs[0].Detail["install_url"] != resp.InstallURL ||
		!slices.Equal(recs[0].Detail["repositories"].([]string), resp.Repositories) {
		t.Fatalf("audit %+v", recs)
	}
}

func TestInstallURLUsesConfiguredWeb(t *testing.T) {
	f := newFx(t)
	f.cfg.GitHubWeb = "https://ghe.example.test/"
	resp := f.registerViaResult("pr-author", 1203, 0, false)
	if resp.InstallURL != "https://ghe.example.test/apps/leniva-ab-pr-author/installations/new" {
		t.Fatalf("url %q", resp.InstallURL)
	}
}

func TestInstallerWithoutEnterpriseFallsBack(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	f.bundle.Owner.Enterprise = ""
	resp := f.registerViaResult("pr-author", 1204, 0, false)
	if len(f.gh.EnterpriseCalls()) != 0 || resp.InstallURL == "" {
		t.Fatalf("calls %+v resp %+v", f.gh.EnterpriseCalls(), resp)
	}
}

// A failing install call leaves the registration in place and hands the admin the manual path.
func TestInstallFailureFallsBack(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	f.gh.FailNext("/enterprises/"+enterprise+"/apps/organizations/leniva-ab/installations", 500)
	resp := f.registerViaResult("pr-author", 1205, 0, false)
	if resp.InstallURL == "" || !slices.Equal(resp.Repositories, []string{"platform-app"}) {
		t.Fatalf("response %+v", resp)
	}
	if reg, ok, _ := f.st.GetRegistration(context.Background(), ownerID, "pr-author"); !ok || reg.Status != "registered" {
		t.Fatalf("registration %+v ok=%v", reg, ok)
	}
	recs := f.installRecords()
	if len(recs) != 1 || recs[0].Decision != "deny" || recs[0].Detail["event"] != "install" {
		t.Fatalf("audit %+v", recs)
	}
	for _, tok := range f.gh.IssuedTokens() {
		if f.gh.TokenValid(tok) {
			t.Fatalf("installer token %s was not revoked", tok)
		}
	}
}

func TestInstallerRoleIsNotInstalled(t *testing.T) {
	f := newFx(t)
	ref := f.emptySlot("installer")
	u, be := f.start("installer", false, nil)
	if be != nil {
		t.Fatal(be)
	}
	state := u[strings.LastIndex(u, "=")+1:]
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	k := newKey(t, installerKeyIx)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := f.kc.Import(context.Background(), ref, der); err != nil {
		t.Fatal(err)
	}
	f.gh.TrustAppKey(installerApp, &k.PublicKey)
	f.gh.SetApp(installerApp, core.AppInfo{ID: installerApp, Slug: "ent-installer", ClientID: "Iv1.inst", OwnerType: "Enterprise", OwnerSlug: enterprise})
	resp, be := f.resultFull(agentSA, onboarding.ResultRequest{State: state, AppID: installerApp, ClientID: "Iv1.inst", Slug: "ent-installer", Outcome: "imported"})
	if be != nil || resp.InstallURL != "" || len(resp.Repositories) != 0 || len(f.installRecords()) != 0 {
		t.Fatalf("resp %+v be %v records %+v", resp, be, f.installRecords())
	}
}

// A rotation's pending App is installed at its result, because Promote needs the installation;
// Promote then makes sure the targets are on it.
func TestInstallRotationAndPromote(t *testing.T) {
	f := newFx(t)
	f.registerViaResult("pr-author", 1210, 0, false)
	f.withInstaller()
	f.registerViaResult("pr-author", 1211, 1, true)
	calls := f.gh.EnterpriseCalls()
	if len(calls) != 1 || calls[0].Method != "POST" || !slices.Equal(calls[0].Repositories, []string{"platform-app"}) {
		t.Fatalf("calls after rotation result: %+v", calls)
	}

	f.gh.AddInstallation(1211, 9711, ownerID)
	if be := f.promote("pr-author"); be != nil {
		t.Fatal(be)
	}
	calls = f.gh.EnterpriseCalls()
	if len(calls) != 2 || calls[1].Method != "PATCH" || calls[1].InstallationID != 9711 ||
		calls[1].Org != "leniva-ab" || !slices.Equal(calls[1].Repositories, []string{"platform-app"}) {
		t.Fatalf("calls after promote: %+v", calls)
	}
	recs := f.installRecords()
	if len(recs) != 3 || recs[2].Detail["installation_id"] != int64(9711) {
		t.Fatalf("audit %+v", recs)
	}
}

func TestPromoteWithoutInstallerCallsNothing(t *testing.T) {
	f := newFx(t)
	f.registerViaResult("pr-author", 1220, 0, false)
	f.registerViaResult("pr-author", 1221, 1, true)
	f.gh.AddInstallation(1221, 9721, ownerID)
	before := len(f.installRecords())
	if be := f.promote("pr-author"); be != nil {
		t.Fatal(be)
	}
	if len(f.gh.EnterpriseCalls()) != 0 || len(f.installRecords()) != before {
		t.Fatalf("calls %+v records %d->%d", f.gh.EnterpriseCalls(), before, len(f.installRecords()))
	}
}

// Without an installer, an owner-repositories rule is named as "all repositories except" the control ones.
func TestNoInstallerNamesAllExceptControl(t *testing.T) {
	f := newFx(t)
	resp := f.registerViaResult("reader", 1230, 0, false)
	if resp.InstallURL == "" || len(resp.Repositories) != 0 ||
		!strings.Contains(resp.Note, "all repositories except: repository ID 2000001, identity-broker-policy") {
		t.Fatalf("response %+v", resp)
	}
}

// The kill switch and the bundle both gate the installer.
func TestInstallerDisabledOrNotInBundleFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*fx)
	}{
		{"disabled_roles", func(f *fx) { f.cfg.DisabledRoles = append(f.cfg.DisabledRoles, "installer") }},
		{"no installer policy", func(f *fx) { delete(f.bundle.Policies, "installer") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			f.withInstaller()
			tc.mut(f)
			resp := f.registerViaResult("pr-author", 1240, 0, false)
			if len(f.gh.EnterpriseCalls()) != 0 || len(f.gh.IssuedTokens()) != 0 {
				t.Fatalf("the installer was used: calls %+v", f.gh.EnterpriseCalls())
			}
			if resp.InstallURL == "" || !slices.Equal(resp.Repositories, []string{"platform-app"}) {
				t.Fatalf("response %+v", resp)
			}
			recs := f.installRecords()
			if len(recs) != 1 || recs[0].Detail["installer"] != "disabled" {
				t.Fatalf("audit %+v", recs)
			}
		})
	}
}

// Targets are decided by ID: the current name comes from GitHub, and an ID it does not list is
// dropped and audited, never installed under a stale bundle name.
func TestInstallResolvesTargetsByID(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	f.gh.SetAccessibleRepos(enterprise, "leniva-ab", []core.Repo{{ID: 2000002, Name: "platform-app-renamed"}})
	f.registerViaResult("pr-author", 1250, 0, false)
	calls := f.gh.EnterpriseCalls()
	if len(calls) != 1 || !slices.Equal(calls[0].Repositories, []string{"platform-app-renamed"}) {
		t.Fatalf("calls %+v", calls)
	}

	f2 := newFx(t)
	f2.withInstaller()
	f2.gh.SetAccessibleRepos(enterprise, "leniva-ab", []core.Repo{{ID: 2000099, Name: "platform-app"}})
	resp := f2.registerViaResult("pr-author", 1251, 0, false)
	if len(f2.gh.EnterpriseCalls()) != 0 || resp.InstallURL != "" {
		t.Fatalf("calls %+v resp %+v", f2.gh.EnterpriseCalls(), resp)
	}
	recs := f2.installRecords()
	if len(recs) != 1 || recs[0].Detail["installer"] != "no targets" || !slices.Equal(recs[0].Detail["dropped_ids"].([]int64), []int64{2000002}) {
		t.Fatalf("audit %+v", recs)
	}
}

// owner-repositories means every accessible repository except the control ones.
func TestInstallOwnerRepositoriesExcludesControl(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	f.registerViaResult("reader", 1260, 0, false)
	calls := f.gh.EnterpriseCalls()
	if len(calls) != 1 || !slices.Equal(calls[0].Repositories, []string{"platform-app", "service-a"}) {
		t.Fatalf("calls %+v", calls)
	}
}

func TestInstallMintsWithoutRepositories(t *testing.T) {
	f := newFx(t)
	f.withInstaller()
	f.registerViaResult("pr-author", 1270, 0, false)
	ids, perms := f.gh.LastMint()
	if len(ids) != 0 || perms["enterprise_organization_installations"] != "write" {
		t.Fatalf("mint %v %v", ids, perms)
	}
}

// The installer App is installed on the enterprise, so its rotation is promoted there.
func TestPromoteInstallerRotation(t *testing.T) {
	ctx := context.Background()
	f := newFx(t)
	f.withInstaller()
	next := f.ref("installer") + "-next"
	f.kc.Create(next)
	u, be := f.start("installer", true, nil)
	if be != nil {
		t.Fatal(be)
	}
	pu, _ := url.Parse(u)
	state := pu.Query().Get("state")
	if _, be := f.claim(agentSA, state); be != nil {
		t.Fatal(be)
	}
	k := newKey(t, installerKeyIx+1)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := f.kc.Import(ctx, next, der); err != nil {
		t.Fatal(err)
	}
	const newApp = int64(901)
	f.gh.TrustAppKey(newApp, &k.PublicKey)
	f.gh.SetApp(newApp, core.AppInfo{ID: newApp, Slug: "ent-installer-2", ClientID: "Iv1.inst2", OwnerType: "Enterprise", OwnerSlug: enterprise})
	req := onboarding.ResultRequest{State: state, AppID: newApp, ClientID: "Iv1.inst2", Slug: "ent-installer-2", Outcome: "imported"}
	if be := f.result(agentSA, req); be != nil {
		t.Fatal(be)
	}

	if be := f.promote("installer"); be == nil || be.Matcher != "installation" {
		t.Fatalf("promote before the enterprise installed it: %+v", be)
	}
	f.gh.AddEnterpriseInstallation(newApp, 5001, enterprise)
	if be := f.promote("installer"); be != nil {
		t.Fatal(be)
	}
	live, ok, _ := f.st.GetRegistration(ctx, ownerID, "installer")
	if !ok || live.AppID != newApp || live.Status != "registered" || live.KeyRef != next {
		t.Fatalf("live %+v ok=%v", live, ok)
	}
	if _, ok, _ := f.st.GetRegistration(ctx, ownerID, "installer@next"); ok {
		t.Fatal("pending entry left behind")
	}
	if n := len(f.gh.EnterpriseCalls()); n != 0 {
		t.Fatalf("promoting the installer installed something: %+v", f.gh.EnterpriseCalls())
	}
}
