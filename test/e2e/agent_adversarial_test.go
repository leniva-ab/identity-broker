package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"mime/multipart"
	"slices"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
)

const (
	entSlug    = "acme-ent"
	installApp = int64(800001)
)

// denials counts the audit records that deny with reason.
func (e *env) denials(reason string) int {
	return len(e.auditWhere(func(a core.AuditRecord) bool { return a.Decision == "deny" && a.Reason == reason }))
}

func (e *env) wantDenied(reason string, n int) {
	e.t.Helper()
	if got := e.denials(reason); got != n {
		e.t.Fatalf("%d audit denials with %s, want %d", got, reason, n)
	}
}

// agentRefused checks the agent turned a callback away because the broker would not hand out the
// state: the browser sees a bad gateway page and GitHub is never asked for the App.
func (e *env) agentRefused(r res) {
	e.t.Helper()
	if r.status != 502 || !bytes.Contains(r.raw, []byte("Claim refused")) {
		e.t.Fatalf("want the agent's claim refused page, got %d %s", r.status, r.raw)
	}
}

func (e *env) slotState(role string) core.KeyState {
	e.t.Helper()
	ks, err := e.custody.Describe(context.Background(), config.KeyRefFor(&e.bundle.Owner, e.cfg.DeployKeyRing(), ownerID, role))
	if err != nil {
		e.t.Fatal(err)
	}
	return ks
}

func (e *env) registered(role string) bool {
	e.t.Helper()
	reg, ok, err := e.store.GetRegistration(context.Background(), ownerID, role)
	if err != nil {
		e.t.Fatal(err)
	}
	return ok && reg.Status == "registered"
}

// nothingKept checks that no key, webhook secret or registration was written since the last reset.
func (e *env) nothingKept(what, role string) {
	e.t.Helper()
	if ks := e.slotState(role); ks != core.KeyEmpty {
		e.t.Fatalf("%s: key slot state %v, want empty", what, ks)
	}
	if e.registered(role) {
		e.t.Fatalf("%s: a registration exists", what)
	}
	for _, ev := range e.rec.Events() {
		if ev.Key == "kms.import" || ev.Key == "secrets.put" || ev.Key == "store.put_registration" {
			e.t.Fatalf("%s: %s after a refusal", what, ev.Key)
		}
	}
}

// agentMismatch checks the agent refused a conversion that is not the claimed App: it reports
// MANIFEST_MISMATCH, the broker audits it, and nothing is imported or registered.
func (e *env) agentMismatch(what string, r res) {
	e.t.Helper()
	if r.status != 422 || !bytes.Contains(r.raw, []byte("MANIFEST_MISMATCH")) {
		e.t.Fatalf("%s: want the agent's 422 MANIFEST_MISMATCH page, got %d %s", what, r.status, r.raw)
	}
	failed := e.auditWhere(func(a core.AuditRecord) bool { return a.Detail["event"] == "result_failed" })
	if len(failed) != 1 || failed[0].Decision != "deny" || failed[0].Reason != "MANIFEST_MISMATCH" {
		e.t.Fatalf("%s: audit records %+v", what, failed)
	}
	e.nothingKept(what, "deps-approve")
}

func (e *env) upload(state string, appID string, key []byte) res {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("app_id", appID)
	fw, _ := mw.CreateFormFile("key", "installer.pem")
	_, _ = fw.Write(key)
	_ = mw.Close()
	return e.do("POST", e.agent.URL+"/import?state="+state, map[string]string{"Content-Type": mw.FormDataContentType()}, buf.Bytes())
}

// installerApp makes the hand-made installer App exist on the fake GitHub: owned by enterprise slug
// and installed on it, with the organization's repositories accessible to it.
func (e *env) installerApp(slug string) {
	key, _ := sharedKey(e.t)
	e.gh.TrustAppKey(installApp, &key.PublicKey)
	e.gh.SetApp(installApp, core.AppInfo{ID: installApp, OwnerID: 77, OwnerType: "Enterprise", OwnerSlug: slug, Slug: "acme-installer", ClientID: "Iv1.installer"})
	e.gh.AddEnterpriseInstallation(installApp, 8001, entSlug)
	e.gh.SetAccessibleRepos(entSlug, "leniva-ab", []core.Repo{
		{ID: policyRepo, Name: "identity-broker-policy"}, {ID: repoOrg, Name: "org-config"},
		{ID: repoA, Name: "service-a"}, {ID: repoB, Name: "service-b"}, {ID: repoApp, Name: "platform-app"},
	})
}

// registerInstaller onboards the installer App through the agent's import page.
func (e *env) registerInstaller() {
	e.t.Helper()
	e.installerApp(entSlug)
	_, keyPEM := sharedKey(e.t)
	r := e.upload(e.startOnly("installer"), "800001", keyPEM)
	if r.status != 200 || !bytes.Contains(r.raw, []byte("Outcome: imported")) {
		e.t.Fatalf("installer upload: %d %s", r.status, r.raw)
	}
	if !e.registered("installer") {
		e.t.Fatal("the installer is not registered")
	}
}

func runAgentAdversarial(t *testing.T) {
	t.Run("A-34", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		e.rec.Reset()
		e.agentMismatch("another owner's App", e.onboard("deps-approve", func(c *core.Conversion) { c.OwnerID = otherOwner }))
	})

	t.Run("A-35", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		state := e.startOnly("deps-approve")
		for name, sub := range map[string]string{
			"another service account": "intruder@e2e.iam.gserviceaccount.com",
			"an AWS role":             "arn:aws:iam::123456789012:role/intruder",
		} {
			t.Run(name, func(t *testing.T) {
				e.t = t
				e.wantDeny(e.agentCall(sub, "/v1/apps/onboarding/claim", map[string]string{"state": state}), 403, "AGENT_IDENTITY_INVALID")
			})
		}
		e.t = t
		bad := e.do("POST", e.onb.URL+"/v1/apps/onboarding/claim", map[string]string{"Authorization": "Bearer not-a-token"}, []byte(`{"state":"`+state+`"}`))
		e.wantDeny(bad, 403, "AGENT_IDENTITY_INVALID")

		// The refused claims did not burn the state: the registered agent still imports with it.
		e.gh.SetConversion("a35", e.conversion("deps-approve"))
		e.wantOK(e.agentCallback("a35", state))

		// A result from another identity is refused and leaves the claimed state for the real agent.
		state = e.startOnly("release")
		e.wantOK(e.agentCall(agentSA, "/v1/apps/onboarding/claim", map[string]string{"state": state}))
		out := map[string]any{"state": state, "outcome": "MANIFEST_MISMATCH"}
		e.wantDeny(e.agentCall("intruder@e2e.iam.gserviceaccount.com", "/v1/apps/onboarding/result", out), 403, "AGENT_IDENTITY_INVALID")
		e.wantOK(e.agentCall(agentSA, "/v1/apps/onboarding/result", out))
	})

	t.Run("A-36", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		e.rec.Reset()
		state := e.startOnly("deps-approve")
		e.gh.SetConversion("a36-1", e.conversion("deps-approve"))
		e.wantOK(e.agentCallback("a36-1", state))
		e.gh.SetConversion("a36-2", e.conversion("deps-approve"))
		e.agentRefused(e.agentCallback("a36-2", state))
		e.wantDeny(e.agentCall(agentSA, "/v1/apps/onboarding/claim", map[string]string{"state": state}), 400, "BAD_REQUEST")
		imports := 0
		for _, ev := range e.rec.Events() {
			if ev.Key == "kms.import" {
				imports++
			}
		}
		if imports != 1 {
			t.Fatalf("%d key imports, want 1", imports)
		}
	})

	t.Run("A-37", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		// GitHub knows the App under another key than the one the agent imports.
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		e.gh.TrustAppKey(e.appIDs["deps-approve"], &other.PublicKey)
		e.rec.Reset()
		r := e.onboard("deps-approve", nil)
		if r.status != 502 || !bytes.Contains(r.raw, []byte("Result not reported")) {
			t.Fatalf("want the agent's result not reported page, got %d %s", r.status, r.raw)
		}
		failed := e.auditWhere(func(a core.AuditRecord) bool { return a.Detail["event"] == "result_failed" })
		if len(failed) != 1 || failed[0].Decision != "deny" || failed[0].Reason != "KEY_APP_MISMATCH" {
			t.Fatalf("audit records %+v", failed)
		}
		if e.registered("deps-approve") {
			t.Fatal("a registration exists")
		}
	})

	t.Run("A-39", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		e.registerInstaller()
		e.rec.Reset()
		r := e.onboard("deps-approve", func(c *core.Conversion) { c.ClientID = "Iv1.a39" })
		e.wantOK(r)
		if bytes.Contains(r.raw, []byte("installations/new")) {
			t.Fatalf("the done page asks for a manual install: %s", r.raw)
		}
		calls := e.gh.EnterpriseCalls()
		if len(calls) != 1 || calls[0].Method != "POST" || calls[0].Enterprise != entSlug || calls[0].Org != "leniva-ab" ||
			calls[0].ClientID != "Iv1.a39" || calls[0].Selection != "selected" || !slices.Equal(calls[0].Repositories, []string{"service-a"}) {
			t.Fatalf("enterprise calls %+v, want one install on exactly service-a", calls)
		}
		installs := e.auditWhere(func(a core.AuditRecord) bool { return a.Detail["event"] == "install" })
		if len(installs) != 1 || installs[0].Decision != "allow" || installs[0].Role != "deps-approve" {
			t.Fatalf("install audit %+v", installs)
		}
		for _, tok := range e.gh.IssuedTokens() {
			if e.gh.TokenValid(tok) {
				t.Fatal("the installer's token was not revoked")
			}
		}
	})

	t.Run("A-40", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		e.rec.Reset()
		r := e.onboard("deps-approve", nil)
		e.wantOK(r)
		if !bytes.Contains(r.raw, []byte("service-a")) {
			t.Fatalf("the done page does not list the repository: %s", r.raw)
		}
		if n := len(e.gh.EnterpriseCalls()); n != 0 {
			t.Fatalf("%d install calls without an installer", n)
		}
		recs := e.auditWhere(func(a core.AuditRecord) bool { return a.Detail["event"] == "install_url" })
		if len(recs) != 1 {
			t.Fatalf("install_url audit records: %+v", recs)
		}
		detail, _ := json.Marshal(recs[0].Detail)
		if !strings.Contains(string(detail), "/apps/leniva-ab-deps-approve/installations/new") || !strings.Contains(string(detail), `"service-a"`) {
			t.Fatalf("install_url record %s", detail)
		}
	})

	t.Run("A-41", func(t *testing.T) {
		_, keyPEM := sharedKey(t)
		e := newEnv(t, opts{skipOnboard: true})
		e.installerApp(entSlug)
		e.startOnly("installer") // makes the slot; the state stays unclaimed
		e.rec.Reset()

		// No claimed state: the upload is refused before the key is read into custody.
		r := e.upload("forged", "800001", keyPEM)
		if r.status != 502 || !bytes.Contains(r.raw, []byte("Claim refused")) {
			t.Fatalf("forged state: %d %s", r.status, r.raw)
		}
		e.nothingKept("forged state", "installer")

		// An App that another enterprise owns.
		e.installerApp("other-ent")
		r = e.upload(e.startOnly("installer"), "800001", keyPEM)
		if r.status != 400 || !bytes.Contains(r.raw, []byte("not owned by the registered enterprise")) {
			t.Fatalf("foreign enterprise: %d %s", r.status, r.raw)
		}
		e.nothingKept("foreign enterprise", "installer")
	})
}
