package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/app"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/flows"
)

func loadFlows(t *testing.T) map[string]flows.Flow {
	t.Helper()
	list, _, err := flows.Load(filepath.Join("..", "..", "docs", "flows"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]flows.Flow{}
	for _, f := range list {
		out[f.ID] = f
	}
	return out
}

func (e *env) wantDeny(r res, status int, reason string) {
	e.t.Helper()
	if r.status != status || r.reason != reason {
		e.t.Fatalf("want %d %s, got %d %s (%s)", status, reason, r.status, r.reason, r.raw)
	}
	if r.auditID == "" {
		e.t.Fatalf("denial without audit_id: %s", r.raw)
	}
	rec, ok := e.auditByID(r.auditID)
	if !ok {
		e.t.Fatalf("no audit record %s", r.auditID)
	}
	if rec.Reason != reason {
		e.t.Fatalf("audit reason %q, want %q", rec.Reason, reason)
	}
}

func (e *env) wantOK(r res) {
	e.t.Helper()
	if r.status != 200 {
		e.t.Fatalf("want 200, got %d %s", r.status, r.raw)
	}
}

func (e *env) noTokens() {
	e.t.Helper()
	if n := len(e.minted()); n != 0 {
		e.t.Fatalf("%d installation tokens were minted, want none", n)
	}
}

func (e *env) noWrites() {
	e.t.Helper()
	if n := len(e.ghRequests("POST", "/reviews")) + len(e.ghRequests("POST", "/graphql")); n != 0 {
		e.t.Fatalf("%d approval or auto-merge requests reached GitHub", n)
	}
}

func (e *env) compare(f flows.Flow) {
	e.t.Helper()
	if err := flows.Compare(f, e.rec.Events()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) compareScene(f flows.Flow, i int) {
	e.t.Helper()
	sc, err := flows.Scenes(f)
	if err != nil || i >= len(sc) {
		e.t.Fatalf("scenes: %v", err)
	}
	if err := flows.CompareScene(f, sc[i].Name, e.rec.Events()); err != nil {
		e.t.Fatal(err)
	}
}

// scene runs one drill scenario and leaves the recorder holding exactly its events.
type scene struct {
	flow string
	run  func(t *testing.T) (*env, res)
	// check asserts the outcome after the events matched.
	check func(e *env, r res)
}

var tokScenes = []scene{
	{"tokdrills", func(t *testing.T) (*env, res) { // 1 feature branch asks for release
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), map[string]any{"ref": "refs/heads/feature/x", "ref_protected": "false"})
		e.rec.Reset()
		return e, e.exchange(tok, "release", nil, nil)
	}, func(e *env, r res) { e.wantDeny(r, 403, "NO_MATCHING_RULE"); e.noTokens() }},
	{"tokdrills", func(t *testing.T) (*env, res) { // 2 captured JWT replayed
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), nil)
		e.wantOK(e.exchange(tok, "release", nil, nil))
		e.rec.Reset()
		return e, e.exchange(tok, "release", nil, nil)
	}, func(e *env, r res) { e.wantDeny(r, 401, "OIDC_REPLAY"); e.oneToken() }},
	{"tokdrills", func(t *testing.T) (*env, res) { // 3 token from another owner
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), map[string]any{"repository_owner_id": "9000002"})
		e.rec.Reset()
		return e, e.exchange(tok, "release", nil, nil)
	}, func(e *env, r res) { e.wantDeny(r, 403, "OWNER_NOT_TRUSTED"); e.noTokens() }},
	{"tokdrills", func(t *testing.T) (*env, res) { // 4 disabled role
		e := newEnv(t, opts{disabled: []string{"release"}})
		tok := e.tok(releaseClaims(), nil)
		e.rec.Reset()
		return e, e.exchange(tok, "release", nil, nil)
	}, func(e *env, r res) { e.wantDeny(r, 400, "ROLE_DISABLED"); e.noTokens() }},
	{"tokdrills", func(t *testing.T) (*env, res) { // 5 more than the rule
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), nil)
		e.rec.Reset()
		return e, e.exchange(tok, "release", nil, map[string]string{"administration": "write"})
	}, func(e *env, r res) { e.wantDeny(r, 403, "SCOPE_EXCEEDS_POLICY"); e.noTokens() }},
	{"tokdrills", func(t *testing.T) (*env, res) { // 6 stolen deps-merge token tries to tag
		e := newEnv(t, opts{})
		// A deps-merge token exists only inside the broker's own webhook job. Asking for one
		// through the exchange is the only way an attacker can try to get it.
		tok := e.tok(releaseClaims(), nil)
		e.rec.Reset()
		return e, e.exchange(tok, "deps-merge", nil, nil)
	}, func(e *env, r res) { e.wantDeny(r, 403, "NO_MATCHING_RULE"); e.noTokens() }},
	{"tokdrills", func(t *testing.T) (*env, res) { // 7 KMS unavailable
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), nil)
		e.f.kms.Store(true)
		e.rec.Reset()
		return e, e.exchange(tok, "release", nil, nil)
	}, func(e *env, r res) { e.wantDeny(r, 503, "KMS_UNAVAILABLE"); e.noTokens() }},
}

func (e *env) oneToken() {
	e.t.Helper()
	if n := len(e.minted()); n != 1 {
		e.t.Fatalf("%d tokens minted, want exactly 1", n)
	}
}

func hookReady(t *testing.T) *env {
	e := newEnv(t, opts{})
	e.dependabotPR(nil)
	return e
}

var hookScenes = []scene{
	{"hookdrills", func(t *testing.T) (*env, res) { // 1 forged
		e := hookReady(t)
		e.rec.Reset()
		return e, e.hook("deps-approve", hook{event: "pull_request", secret: []byte("not-the-secret")}, prPayload("opened", headSHA))
	}, func(e *env, r res) { e.wantHookDeny(r); e.noTokens(); e.noWrites() }},
	{"hookdrills", func(t *testing.T) (*env, res) { // 2 replay
		e := hookReady(t)
		h := hook{event: "pull_request", delivery: "replayed-1"}
		e.wantOK(e.hook("deps-approve", h, prPayload("closed", headSHA)))
		e.rec.Reset()
		return e, e.hook("deps-approve", h, prPayload("closed", headSHA))
	}, func(e *env, r res) {
		e.wantOK(r)
		if len(e.auditWhere(func(a core.AuditRecord) bool { return a.Detail["outcome"] == "duplicate" })) != 1 {
			e.t.Fatal("no duplicate audit record")
		}
	}},
	{"hookdrills", func(t *testing.T) (*env, res) { // 3 writer pushes into a Dependabot PR
		e := newEnv(t, opts{})
		e.dependabotPR(func(_ *core.PullRequest, _ *[]core.PRFile, a *[]int64) { *a = []int64{botID, 4242} })
		e.rec.Reset()
		return e, e.hook("deps-approve", hook{event: "pull_request"}, prPayload("synchronize", headSHA))
	}, func(e *env, r res) { e.wantOK(r); e.noWrites(); e.wantNoAction("commits") }},
	{"hookdrills", func(t *testing.T) (*env, res) { // 4 major bump
		e := newEnv(t, opts{})
		e.dependabotPR(func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			*f = []core.PRFile{{Filename: "package.json", Status: "modified", Patch: pkgMajor}}
		})
		e.rec.Reset()
		return e, e.hook("deps-approve", hook{event: "pull_request"}, prPayload("opened", headSHA))
	}, func(e *env, r res) { e.wantOK(r); e.noWrites(); e.wantNoAction("versions", "files") }},
	{"hookdrills", func(t *testing.T) (*env, res) { // 5 unexpected bypass actor
		e := newEnv(t, opts{})
		e.gh.SetRuleset("leniva-ab/service-a", 5, []core.BypassActor{{ActorID: 77, ActorType: "User"}})
		e.rec.Reset()
		return e, e.rulesetHook("created")
	}, func(e *env, r res) {
		e.wantOK(r)
		e.wantAlert("unexpected_bypass_actor")
		e.noWrites()
	}},
}

func (e *env) wantHookDeny(r res) {
	e.t.Helper()
	if r.status != 401 || r.reason != "WEBHOOK_SIGNATURE_INVALID" || r.auditID == "" {
		e.t.Fatalf("want 401 WEBHOOK_SIGNATURE_INVALID, got %d %s", r.status, r.raw)
	}
	if _, ok := e.auditByID(r.auditID); !ok {
		e.t.Fatal("no audit record for the rejected delivery")
	}
}

func (e *env) wantNoAction(checks ...string) {
	e.t.Helper()
	recs := e.auditWhere(func(a core.AuditRecord) bool { return a.Kind == "webhook" && a.Detail["outcome"] == "no_action" })
	if len(recs) != 1 {
		e.t.Fatalf("want one no_action audit record, got %d", len(recs))
	}
	for _, c := range checks {
		if recs[0].Detail["check"] == c {
			return
		}
	}
	e.t.Fatalf("no_action check %v, want one of %v", recs[0].Detail["check"], checks)
}

func (e *env) wantAlert(kind string) {
	e.t.Helper()
	if len(e.auditWhere(func(a core.AuditRecord) bool { return a.Kind == "alert" && a.Detail["alert"] == kind })) == 0 {
		e.t.Fatalf("no %s alert in the audit log", kind)
	}
}

func TestInProcess(t *testing.T) {
	fl := loadFlows(t)

	// Scene subtests: one drill scene each, compared with docs/flows.
	// Flow subtests below run the main flows.
	t.Run("flow-exchange", func(t *testing.T) {
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), nil)
		e.rec.Reset()
		r := e.exchange(tok, "release", nil, nil)
		e.wantOK(r)
		e.compare(fl["exchange"])
	})

	t.Run("flow-deps", func(t *testing.T) {
		e := hookReady(t)
		e.rec.Reset()
		e.wantOK(e.hook("deps-approve", hook{event: "pull_request"}, prPayload("opened", headSHA)))
		e.compare(fl["deps"])
		e.wantApproved()
	})

	t.Run("flow-deploy", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.gateSetup("production", true, nil)
		e.rec.Reset()
		e.wantOK(e.gateHook("production"))
		e.compare(fl["deploy"])
		e.wantAnswer("approved")
	})

	t.Run("flow-onboarding", func(t *testing.T) {
		// A registered role cannot be onboarded again, so this scenario starts without Apps.
		e := newEnv(t, opts{skipOnboard: true})
		e.rec.Reset()
		e.wantOK(e.onboard("deps-approve", nil))
		e.compare(fl["onboarding"])
		if reg, ok, _ := e.store.GetRegistration(t.Context(), ownerID, "deps-approve"); !ok || reg.Status != "registered" {
			t.Fatal("deps-approve not registered")
		}
	})

	t.Run("flow-bundle", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.rec.Reset()
		if _, err := app.LoadBundles(e.cfg); err != nil {
			t.Fatal(err)
		}
		for _, r := range e.bundle.RunCases(time.Now()) {
			if !r.Pass {
				t.Fatalf("policy case failed: %s %s", r.Role, r.Name)
			}
		}
		e.compare(fl["bundle"])
	})

	for i := range tokScenes {
		i := i
		t.Run(fmt.Sprintf("flow-tokdrills-scene-%d", i+1), func(t *testing.T) {
			e, r := tokScenes[i].run(t)
			e.compareScene(fl["tokdrills"], i)
			tokScenes[i].check(e, r)
		})
	}
	for i := range hookScenes {
		i := i
		t.Run(fmt.Sprintf("flow-hookdrills-scene-%d", i+1), func(t *testing.T) {
			e, r := hookScenes[i].run(t)
			e.compareScene(fl["hookdrills"], i)
			hookScenes[i].check(e, r)
		})
	}

	runAdversarial(t, fl)
}

func (e *env) wantApproved() {
	e.t.Helper()
	if len(e.ghRequests("POST", "/reviews")) != 1 {
		e.t.Fatalf("want one approval, got %v", e.ghRequests("POST", "/reviews"))
	}
	if len(e.ghRequests("POST", "/graphql")) != 1 {
		e.t.Fatal("want one auto-merge request")
	}
	for _, tok := range e.gh.IssuedTokens() {
		if e.gh.TokenValid(tok) {
			e.t.Fatalf("a webhook token was not revoked")
		}
	}
	if len(e.auditWhere(func(a core.AuditRecord) bool { return a.Detail["outcome"] == "approved" })) != 1 {
		e.t.Fatal("no approved audit record")
	}
}

func (e *env) wantAnswer(state string) {
	e.t.Helper()
	reqs := e.ghRequests("POST", "/deployment_protection_rule")
	if len(reqs) != 1 {
		e.t.Fatalf("want one deployment answer, got %d", len(reqs))
	}
	b, _ := json.Marshal(reqs[0].Body)
	if !strings.Contains(string(b), `"`+state+`"`) {
		e.t.Fatalf("deployment answer %s, want state %s", b, state)
	}
}

func (e *env) answerText() string {
	reqs := e.ghRequests("POST", "/deployment_protection_rule")
	if len(reqs) != 1 {
		e.t.Fatalf("want one deployment answer, got %d", len(reqs))
	}
	b, _ := json.Marshal(reqs[0].Body)
	return string(b)
}

// tamper rewrites one file of a bundle archive and returns the new archive and its pin.
func tamper(t *testing.T, archive []byte, name string, edit func(string) string) ([]byte, string) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	tw := tar.NewWriter(zw)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(tr)
		if h.Name == name {
			data = []byte(edit(string(data)))
			h.Size = int64(len(data))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(data)
	}
	_ = tw.Close()
	_ = zw.Close()
	sum := sha256.Sum256(out.Bytes())
	return out.Bytes(), hex.EncodeToString(sum[:])
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}
