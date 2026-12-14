package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/app"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/flows"
	"github.com/leniva-ab/identity-broker/internal/policy"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

func runTok(t *testing.T, fl map[string]flows.Flow, i int) *env {
	t.Helper()
	e, r := tokScenes[i].run(t)
	e.compareScene(fl["tokdrills"], i)
	tokScenes[i].check(e, r)
	return e
}

func runHook(t *testing.T, fl map[string]flows.Flow, i int) *env {
	t.Helper()
	e, r := hookScenes[i].run(t)
	e.compareScene(fl["hookdrills"], i)
	hookScenes[i].check(e, r)
	return e
}

func now() int64 { return time.Now().Unix() }

const prPolicyWF = "leniva-ab/shared-workflows/.github/workflows/pr-policy.yml@refs/heads/main"

func runAdversarial(t *testing.T, fl map[string]flows.Flow) {
	t.Run("A-01", func(t *testing.T) {
		e := newEnv(t, opts{})
		other := oidc.NewIssuer(t)
		tok := e.tokWith(other, releaseClaims(), nil)
		e.rec.Reset()
		e.wantDeny(e.exchange(tok, "release", nil, nil), 401, "OIDC_INVALID")
		e.noTokens()
		e.wantDeny(e.exchange("not.a.jwt", "release", nil, nil), 401, "OIDC_INVALID")
		if r := e.do("POST", e.exch.URL+"/v1/tokens", nil, []byte(`{"role":"release"}`)); r.status != 401 || r.reason != "OIDC_INVALID" {
			t.Fatalf("no bearer: %d %s", r.status, r.raw)
		}
	})

	t.Run("A-02", func(t *testing.T) {
		e := newEnv(t, opts{})
		n := now()
		cases := []struct {
			name   string
			over   map[string]any
			reason string
		}{
			{"wrong aud", map[string]any{"aud": "https://other.test"}, "OIDC_INVALID"},
			{"wrong iss", map[string]any{"iss": "https://evil.test"}, "OIDC_INVALID"},
			{"expired", map[string]any{"iat": n - 100, "nbf": n - 100, "exp": n - 10}, "OIDC_EXPIRED"},
			{"iat too old", map[string]any{"iat": n - 360, "nbf": n - 360, "exp": n + 300}, "OIDC_EXPIRED"},
		}
		for _, c := range cases {
			e.wantDeny(e.exchangeClaims(releaseClaims(), c.over, "release", nil, nil), 401, c.reason)
		}
		e.noTokens()
	})

	t.Run("A-03", func(t *testing.T) { runTok(t, fl, 2) })

	t.Run("A-04", func(t *testing.T) {
		runTok(t, fl, 1)
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), nil)
		const n = 8
		out := make([]res, n)
		var wg sync.WaitGroup
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				out[i] = e.exchange(tok, "release", nil, nil)
			}()
		}
		wg.Wait()
		ok, replay := 0, 0
		for _, r := range out {
			switch {
			case r.status == 200:
				ok++
			case r.status == 401 && r.reason == "OIDC_REPLAY":
				replay++
			}
		}
		if ok != 1 || replay != n-1 {
			t.Fatalf("concurrent replay: %d ok, %d replay of %d", ok, replay, n)
		}
		e.oneToken()
	})

	t.Run("A-05", func(t *testing.T) {
		runTok(t, fl, 0)
		e := newEnv(t, opts{})
		e.wantDeny(e.exchangeClaims(releaseClaims(), map[string]any{"ref_protected": "false"}, "release", nil, nil), 403, "NO_MATCHING_RULE")
		e.noTokens()
	})

	t.Run("A-06", func(t *testing.T) {
		e := newEnv(t, opts{})
		for _, wf := range []string{
			"leniva-ab/shared-workflows/.github/workflows/other.yml@refs/heads/main",
			"leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/evil",
			"evil-org/evil-workflows/.github/workflows/release-tag.yml@refs/heads/main",
		} {
			e.wantDeny(e.exchangeClaims(releaseClaims(), map[string]any{"job_workflow_ref": wf}, "release", nil, nil), 403, "NO_MATCHING_RULE")
		}
		e.wantDeny(e.exchangeClaims(releaseClaims(), map[string]any{"job_workflow_ref": nil}, "release", nil, nil), 403, "NO_MATCHING_RULE")
		e.noTokens()

		// The reporter rule pins the workflow commit.
		reporter := map[string]any{
			"repository": "leniva-ab/service-a", "repository_id": "3000001", "ref": "refs/heads/main", "ref_protected": "true",
			"event_name": "push", "job_workflow_ref": "leniva-ab/shared-workflows/.github/workflows/report.yml@refs/heads/main",
		}
		bad := e.exchangeClaims(reporter, map[string]any{"job_workflow_sha": strings.Repeat("c", 40)}, "reporter", nil, nil)
		e.wantDeny(bad, 403, "NO_MATCHING_RULE")
		if rec, _ := e.auditByID(bad.auditID); rec.Matcher != "job_workflow_sha" {
			t.Fatalf("audit matcher %q, want job_workflow_sha", rec.Matcher)
		}
		e.wantDeny(e.exchangeClaims(reporter, map[string]any{"job_workflow_sha": nil}, "reporter", nil, nil), 403, "NO_MATCHING_RULE")
		e.noTokens()
		e.wantOK(e.exchangeClaims(reporter, map[string]any{"job_workflow_sha": strings.Repeat("a", 40)}, "reporter", nil, nil))
	})

	t.Run("A-07", func(t *testing.T) {
		runTok(t, fl, 4)
		e := newEnv(t, opts{})
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", nil, map[string]string{"workflows": "write"}), 403, "SCOPE_EXCEEDS_POLICY")
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", nil, map[string]string{"contents": "admin"}), 403, "SCOPE_EXCEEDS_POLICY")
		e.noTokens()
	})

	t.Run("A-08", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", []string{"service-b"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", []string{"no-such-repo"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.noTokens()
	})

	t.Run("A-09", func(t *testing.T) {
		e := newEnv(t, opts{renamedA: true})
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", nil, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", []string{"service-a"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.noTokens()
	})

	t.Run("A-10", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.wantDeny(e.exchangeClaims(releaseClaims(), map[string]any{"event_name": "pull_request_target"}, "release", nil, nil), 403, "NO_MATCHING_RULE")
		e.noTokens()
	})

	t.Run("A-11", func(t *testing.T) {
		runTok(t, fl, 6)
		e := newEnv(t, opts{})
		e.f.store.Store(true)
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", nil, nil), 503, "STORE_UNAVAILABLE")
		e.noTokens()

		e = newEnv(t, opts{})
		e.gh.FailNext("/app/installations", 500)
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", nil, nil), 503, "SCM_UNAVAILABLE")
		e.noTokens()
	})

	t.Run("A-12", func(t *testing.T) {
		e := newEnv(t, opts{skipOnboard: true})
		ref := config.KeyRefFor(&e.bundle.Owner, e.cfg.DeployKeyRing(), ownerID, "deps-approve")
		noImport := func() {
			t.Helper()
			ks, _ := e.custody.Describe(context.Background(), ref)
			if ks != core.KeyEmpty {
				t.Fatalf("key slot state %v, want empty", ks)
			}
			if _, ok, _ := e.store.GetRegistration(context.Background(), ownerID, "deps-approve"); ok {
				t.Fatal("registration written without a valid callback")
			}
		}
		if r := e.do("GET", e.onb.URL+"/v1/apps/callback?code=x", nil, nil); r.status != 400 || r.reason != "BAD_REQUEST" {
			t.Fatalf("missing state: %d %s", r.status, r.raw)
		}
		e.wantDeny(e.do("GET", e.onb.URL+"/v1/apps/callback?code=x&state=forged", nil, nil), 400, "BAD_REQUEST")
		noImport()

		// Expired: the state outlives its ten minutes.
		state := e.startOnly("deps-approve")
		e.f.skew.Store(int64(11 * time.Minute))
		e.wantDeny(e.do("GET", e.onb.URL+"/v1/apps/callback?code=x&state="+state, nil, nil), 400, "BAD_REQUEST")
		e.f.skew.Store(0)
		noImport()

		// Reused: only the first callback may import.
		state = e.startOnly("deps-approve")
		for i := range 2 {
			code := "reuse-" + strconv.Itoa(i)
			e.gh.SetConversion(code, e.conversion("deps-approve"))
			r := e.do("GET", e.onb.URL+"/v1/apps/callback?code="+code+"&state="+state, nil, nil)
			if i == 0 {
				e.wantOK(r)
			} else {
				e.wantDeny(r, 400, "BAD_REQUEST")
			}
		}
		imports := 0
		for _, ev := range e.rec.Events() {
			if ev.Key == "kms.import" {
				imports++
			}
		}
		if imports != 1 {
			t.Fatalf("%d key imports, want 1", imports)
		}

		// A rotation leaves the live App serving until it is promoted.
		t.Run("rotation waits for promote", func(t *testing.T) {
			e := newEnv(t, opts{})
			oldApp := e.appIDs["release"]
			key, _ := sharedKey(t)
			const newApp = int64(777001)
			e.gh.TrustAppKey(newApp, &key.PublicKey)
			head := map[string]string{"Authorization": "Bearer " + e.tok(map[string]any{
				"repository_id": strconv.FormatInt(policyRepo, 10), "job_workflow_ref": wfOnboard, "environment": "onboarding",
				"ref": "refs/heads/main", "event_name": "workflow_dispatch",
			}, nil)}
			post := func(body string) res {
				head["Authorization"] = "Bearer " + e.tok(map[string]any{
					"repository_id": strconv.FormatInt(policyRepo, 10), "job_workflow_ref": wfOnboard, "environment": "onboarding",
					"ref": "refs/heads/main", "event_name": "workflow_dispatch",
				}, nil)
				return e.do("POST", e.onb.URL+"/v1/apps/onboarding", head, []byte(body))
			}

			start := post(`{"role":"release","rotate":true}`)
			e.wantOK(start)
			var u struct{ URL string }
			_ = json.Unmarshal(start.raw, &u)
			conv := e.conversion("release")
			conv.AppID = newApp
			e.gh.SetConversion("rot-code", conv)
			e.wantOK(e.do("GET", e.onb.URL+"/v1/apps/callback?code=rot-code&state="+u.URL[strings.LastIndex(u.URL, "/")+1:], nil, nil))

			mint := func(inst int64) int {
				e.wantOK(e.exchangeClaims(releaseClaims(), nil, "release", nil, nil))
				return len(e.ghRequests("POST", "/app/installations/"+strconv.FormatInt(inst, 10)+"/access_tokens"))
			}
			if mint(9000+oldApp) == 0 {
				t.Fatal("the old App stopped minting after the rotation callback")
			}
			e.wantDeny(post(`{"role":"release","promote":true}`), 400, "BAD_REQUEST")

			e.gh.AddInstallation(newApp, 9000+newApp, ownerID)
			e.gh.AddRepo(9000+newApp, core.Repo{ID: repoA, OwnerID: ownerID, Name: "service-a", FullName: "leniva-ab/service-a"})
			e.wantOK(post(`{"role":"release","promote":true}`))
			reg, _, _ := e.store.GetRegistration(context.Background(), ownerID, "release")
			if reg.AppID != newApp || reg.Status != "registered" {
				t.Fatalf("registration after promote: %+v", reg)
			}
			if mint(9000+newApp) == 0 {
				t.Fatal("the new App does not mint after promote")
			}
		})
	})

	t.Run("A-14", func(t *testing.T) {
		e := newEnv(t, opts{})
		r := e.exchangeClaims(releaseClaims(), nil, "release", nil, nil)
		e.wantOK(r)
		var body struct {
			Token        string            `json:"token"`
			Repositories []string          `json:"repositories"`
			Permissions  map[string]string `json:"permissions"`
			PolicyBundle string            `json:"policy_bundle"`
			AuditID      string            `json:"audit_id"`
		}
		if err := json.Unmarshal(r.raw, &body); err != nil {
			t.Fatal(err)
		}
		_, sha := buildBundle(t)
		if body.Token == "" || body.PolicyBundle != "sha256:"+sha || len(body.Repositories) != 1 || body.Repositories[0] != "service-a" ||
			len(body.Permissions) != 1 || body.Permissions["contents"] != "write" || body.AuditID == "" {
			t.Fatalf("response %s", r.raw)
		}
		ids, perms := e.gh.LastMint()
		if len(ids) != 1 || ids[0] != repoA || len(perms) != 1 || perms["contents"] != "write" {
			t.Fatalf("fake GitHub saw ids=%v perms=%v", ids, perms)
		}
		var mb []byte
		for _, q := range e.ghRequests("POST", "/access_tokens") {
			if m, ok := q.Body.(map[string]any); ok && m["repository_ids"] != nil {
				mb, _ = json.Marshal(q.Body)
			}
		}
		if !strings.Contains(string(mb), `"repository_ids":[`+strconv.FormatInt(repoA, 10)+`]`) {
			t.Fatalf("mint request %s", mb)
		}
		rec, ok := e.auditByID(body.AuditID)
		if !ok || rec.Kind != "token" || rec.Decision != "allow" || rec.TokenSHA256 == "" {
			t.Fatalf("audit record %+v", rec)
		}
	})

	t.Run("A-15", func(t *testing.T) {
		e := newEnv(t, opts{})
		r := e.exchangeClaims(releaseClaims(), nil, "release", nil, nil)
		e.wantOK(r)
		var body struct{ Token string }
		_ = json.Unmarshal(r.raw, &body)
		if !e.gh.TokenValid(body.Token) {
			t.Fatal("token not valid after mint")
		}
		if s := e.revoke(body.Token); s >= 300 || e.gh.TokenValid(body.Token) {
			t.Fatalf("revoke: status %d valid=%v", s, e.gh.TokenValid(body.Token))
		}
		if s := e.revoke(body.Token); s >= 500 || e.gh.TokenValid(body.Token) {
			t.Fatalf("second revoke: status %d valid=%v", s, e.gh.TokenValid(body.Token))
		}
	})

	t.Run("A-16", func(t *testing.T) {
		e := newEnv(t, opts{})
		// A policy file in the target repository cannot widen the grant: the broker never reads
		// repository contents, and the bundle still caps the request.
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", nil, map[string]string{"administration": "write"}), 403, "SCOPE_EXCEEDS_POLICY")
		e.wantOK(e.exchangeClaims(releaseClaims(), nil, "release", nil, nil))
		for _, r := range e.gh.Requests() {
			if strings.Contains(r.Path, "/contents/") || strings.Contains(r.Path, "/git/") {
				t.Fatalf("broker read repository content: %s %s", r.Method, r.Path)
			}
		}
	})

	t.Run("A-17", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.wantDeny(e.exchangeClaims(readerClaims(), nil, "reader", []string{"secret-repo"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.wantDeny(e.exchangeClaims(releaseClaims(), nil, "release", []string{"secret-repo"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.noTokens()
		// The reader role itself works for the caller's own repositories.
		e.wantOK(e.exchangeClaims(readerClaims(), nil, "reader", []string{"service-a", "SERVICE-A", "service-b"}, nil))
	})

	t.Run("A-18", func(t *testing.T) {
		e := newEnv(t, opts{})
		tok := e.tok(releaseClaims(), nil)
		e.audit.FailWith(errors.New("audit sink down"))
		r := e.exchange(tok, "release", nil, nil)
		if r.status != 503 || r.reason != "AUDIT_UNAVAILABLE" || r.auditID == "" || bytes.Contains(r.raw, []byte("fakeinst_")) {
			t.Fatalf("got %d %s", r.status, r.raw)
		}
		e.oneToken()
		if e.gh.TokenValid(e.minted()[0]) {
			t.Fatal("token still valid after the audit write failed")
		}
	})

	t.Run("A-19", func(t *testing.T) {
		e := newEnv(t, opts{})
		cfg := *e.cfg
		cfg.Owners = append([]config.OwnerConfig(nil), cfg.Owners...)
		cfg.Owners[0].BundleSHA256 = strings.Repeat("0", 64)
		if _, err := app.LoadBundles(&cfg); err == nil {
			t.Fatal("broker started with a bundle that differs from its pin")
		}
		bp, _ := buildBundle(t)
		raw, _ := os.ReadFile(bp)
		// Reader's cases only request contents:read, so adding administration:read to the rule
		// breaks nothing but the manifest ceiling.
		edit := func(s string) string {
			return strings.Replace(s, "permissions: { contents: read, metadata: read }", "permissions: { contents: read, metadata: read, administration: read }", 1)
		}
		dir := t.TempDir()
		copyDir(t, policyDir(), dir)
		p := filepath.Join(dir, "policies", "reader.yaml")
		b, _ := os.ReadFile(p)
		if edit(string(b)) == string(b) {
			t.Fatal("edit did not change the rule")
		}
		_ = os.WriteFile(p, []byte(edit(string(b))), 0o644)
		if _, err := policy.BuildArchive(dir, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "exceeds the app manifest") {
			t.Fatalf("build: want the manifest ceiling error, got %v", err)
		}
		e.startRefused(t, raw, "exceeds the app manifest", edits{"policies/reader.yaml": edit})
	})

	t.Run("A-20", func(t *testing.T) { runTok(t, fl, 3) })

	t.Run("A-21", func(t *testing.T) {
		for name, mut := range map[string]func(*core.Conversion){
			"other owner": func(c *core.Conversion) { c.OwnerID = otherOwner },
			"other permissions": func(c *core.Conversion) {
				c.Permissions = core.Permissions{"administration": "write", "pull_requests": "write"}
			},
			"other events": func(c *core.Conversion) { c.Events = []string{"push"} },
		} {
			e := newEnv(t, opts{skipOnboard: true})
			e.rec.Reset()
			e.wantDeny(e.onboard("deps-approve", mut), 400, "ONBOARDING_MISMATCH")
			ks, _ := e.custody.Describe(context.Background(), config.KeyRefFor(&e.bundle.Owner, e.cfg.DeployKeyRing(), ownerID, "deps-approve"))
			if ks != core.KeyEmpty {
				t.Fatalf("%s: key imported", name)
			}
			for _, ev := range e.rec.Events() {
				if ev.Key == "kms.import" || ev.Key == "secrets.put" || ev.Key == "store.put_registration" {
					t.Fatalf("%s: %s after a mismatch", name, ev.Key)
				}
			}
		}
	})

	t.Run("A-23", func(t *testing.T) {
		runHook(t, fl, 0)
		e := hookReady(t)
		e.wantHookDeny(e.hook("deps-approve", hook{event: "pull_request", noSig: true}, prPayload("opened", headSHA)))
		e.wantHookDeny(e.hook("deps-approve", hook{event: "pull_request", badSig: true}, prPayload("opened", headSHA)))
		e.wantHookDeny(e.hook("deps-approve", hook{event: "pull_request", appID: 99999}, prPayload("opened", headSHA)))
		e.noTokens()
		e.noWrites()
	})

	t.Run("A-24", func(t *testing.T) {
		runHook(t, fl, 1)
		e := hookReady(t)
		h := hook{event: "pull_request", delivery: "once"}
		e.wantOK(e.hook("deps-approve", h, prPayload("opened", headSHA)))
		e.wantApproved()
		mints := len(e.gh.IssuedTokens())
		e.wantOK(e.hook("deps-approve", h, prPayload("opened", headSHA)))
		if len(e.ghRequests("POST", "/reviews")) != 1 || len(e.gh.IssuedTokens()) != mints {
			t.Fatal("a replayed delivery was acted on")
		}
	})

	t.Run("A-25", func(t *testing.T) {
		runHook(t, fl, 2)
		runHook(t, fl, 3)
		type c struct {
			name  string
			check []string
			pr    func(*core.PullRequest, *[]core.PRFile, *[]int64)
			sha   string
		}
		for _, k := range []c{
			{"author differs from payload claim", []string{"author"}, func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) {
				p.AuthorLogin, p.AuthorType, p.AuthorID = "mallory", "User", 4242
			}, headSHA},
			{"non-manifest file changed", []string{"files"}, func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
				*f = append(*f, core.PRFile{Filename: "main.go", Status: "modified", Patch: "@@ -1 +1 @@\n-a\n+b\n"})
			}, headSHA},
			{"head moved since the event", []string{"head"}, nil, strings.Repeat("3", 40)},
		} {
			e := newEnv(t, opts{})
			e.dependabotPR(k.pr)
			e.wantOK(e.hook("deps-approve", hook{event: "pull_request"}, prPayload("opened", k.sha)))
			e.noWrites()
			e.wantNoAction(k.check...)
		}
	})

	t.Run("A-26", func(t *testing.T) {
		e := hookReady(t)
		e.wantOK(e.hook("deps-approve", hook{event: "pull_request"}, prPayload("opened", headSHA)))
		e.wantApproved()
		rv := e.ghRequests("POST", "/reviews")
		b, _ := json.Marshal(rv[0].Body)
		if !strings.Contains(string(b), "APPROVE") || !strings.Contains(string(b), headSHA) || !strings.Contains(rv[0].Path, "/repos/leniva-ab/service-a/pulls/7/") {
			t.Fatalf("approval %s %s", rv[0].Path, b)
		}
		g, _ := json.Marshal(e.ghRequests("POST", "/graphql")[0].Body)
		if !strings.Contains(string(g), "enablePullRequestAutoMerge") || !strings.Contains(string(g), "PR_node_7") {
			t.Fatalf("auto-merge request %s", g)
		}
		if n := len(e.minted()); n != 3 {
			t.Fatalf("%d tokens minted, want read, approve and merge", n)
		}
	})

	t.Run("A-27", func(t *testing.T) {
		type c struct {
			name, env, reason string
			protected         bool
			checks            []core.CheckRun
			setup             func(*env)
		}
		fail := []core.CheckRun{
			{Name: "ci", Status: "completed", Conclusion: "failure", AppID: 1, CheckSuiteID: 901},
			{Name: "gate", Status: "in_progress", AppID: 2, CheckSuiteID: gateSuite},
		}
		for _, k := range []c{
			{"unprotected ref", "production", "ref not protected", false, nil, nil},
			{"failed check", "production", "checks not successful", true, fail, nil},
			{"no matching environment rule", "qa", "no matching rule", true, nil, nil},
			{"change freeze", "staging", "change freeze active", true, nil, nil},
			{"GitHub API error", "production", "lookup failed", true, nil, func(e *env) {
				e.gh.FailNext("/repos/leniva-ab/platform-app/deployments/77", 500)
			}},
		} {
			e := newEnv(t, opts{})
			e.gateSetup(k.env, k.protected, k.checks)
			if k.setup != nil {
				k.setup(e)
			}
			e.wantOK(e.gateHook(k.env))
			e.wantAnswer("rejected")
			if !strings.Contains(e.answerText(), k.reason) {
				t.Fatalf("%s: answer %s lacks %q", k.name, e.answerText(), k.reason)
			}
			if len(e.auditWhere(func(a core.AuditRecord) bool { return a.Kind == "webhook" && a.Detail["outcome"] == "rejected" })) != 1 {
				t.Fatalf("%s: no rejected audit record", k.name)
			}
		}
	})

	t.Run("A-28", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.gateSetup("production", true, nil)
		e.wantOK(e.gateHook("production"))
		e.wantAnswer("approved")
		for _, tok := range e.gh.IssuedTokens() {
			if e.gh.TokenValid(tok) {
				t.Fatal("gate token not revoked")
			}
		}
	})

	t.Run("A-29", func(t *testing.T) {
		runHook(t, fl, 4)
		e := newEnv(t, opts{})
		e.gh.SetRuleset("leniva-ab/service-a", 5, nil)
		e.wantOK(e.rulesetHook("edited"))
		e.wantAlert("protection_lost")
		e.noWrites()
	})

	t.Run("A-30", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.dependabotPR(func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) {
			p.AuthorLogin, p.AuthorType, p.AuthorID = e.slugs["release"]+"[bot]", "Bot", botID
		})
		e.wantOK(e.hook("deps-approve", hook{event: "pull_request"}, prPayload("opened", headSHA)))
		e.noWrites()
		e.wantNoAction("author")
	})

	t.Run("A-31", func(t *testing.T) {
		bp, _ := buildBundle(t)
		raw, _ := os.ReadFile(bp)
		// The release cases carry the workflow ref too, so they change with the rule and only
		// the trusted-repository guard can refuse the bundle.
		edit := func(s string) string {
			return strings.ReplaceAll(s, "leniva-ab/shared-workflows/", "leniva-ab/evil-workflows/")
		}
		dir := t.TempDir()
		copyDir(t, policyDir(), dir)
		for _, f := range []string{"policies/release.yaml", "tests/release/cases.yaml"} {
			p := filepath.Join(dir, f)
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(p, []byte(edit(string(b))), 0o644)
		}
		const guard = "is not in a trusted workflow repository"
		if _, err := policy.BuildArchive(dir, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), guard) {
			t.Fatalf("build: want the trusted-repository error, got %v", err)
		}
		newEnv(t, opts{}).startRefused(t, raw, guard, edits{"policies/release.yaml": edit, "tests/release/cases.yaml": edit})
	})

	t.Run("A-32", func(t *testing.T) {
		e := newEnv(t, opts{})
		for _, wf := range []string{
			"leniva-ab/shared-workflows/.github/workflows/other.yml@refs/heads/main",
			"leniva-ab/shared-workflows/.github/workflows/pr-policy.yml@refs/heads/feature",
		} {
			e.wantDeny(e.exchangeClaims(governanceClaims(wf), nil, "governance", nil, nil), 403, "NO_MATCHING_RULE")
		}
		e.wantDeny(e.exchangeClaims(governanceClaims(prPolicyWF), nil, "governance", []string{"service-b"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.noTokens()
		e.wantOK(e.exchangeClaims(governanceClaims(prPolicyWF), nil, "governance", nil, nil))
		ids, _ := e.gh.LastMint()
		if len(ids) != 1 || ids[0] != repoA {
			t.Fatalf("governance token for %v", ids)
		}
	})

	t.Run("A-33", func(t *testing.T) {
		e := newEnv(t, opts{})
		e.wantDeny(e.exchangeClaims(seedClaims(seedWF), nil, "org-admin", []string{"old-repo"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
		e.wantDeny(e.exchangeClaims(seedClaims("leniva-ab/shared-workflows/.github/workflows/other.yml@refs/heads/main"), nil, "org-admin", []string{"new-repo"}, nil), 403, "NO_MATCHING_RULE")
		for _, tok := range e.minted() {
			if e.gh.TokenValid(tok) {
				t.Fatal("probe token not revoked")
			}
		}
		before := len(e.minted())
		e.wantOK(e.exchangeClaims(seedClaims(seedWF), nil, "org-admin", []string{"new-repo"}, nil))
		ids, perms := e.gh.LastMint()
		if len(ids) != 1 || ids[0] != repoNew || perms["contents"] != "write" || perms["workflows"] != "write" {
			t.Fatalf("seed token ids=%v perms=%v", ids, perms)
		}
		toks := e.minted()
		if len(toks) != before+2 || e.gh.TokenValid(toks[len(toks)-2]) || !e.gh.TokenValid(toks[len(toks)-1]) {
			t.Fatalf("probe/seed tokens: %d minted", len(toks)-before)
		}

		// An org admin creates the repository after the installation was cached (SPEC §8.1).
		t.Run("repository created after a first mint", func(t *testing.T) {
			e := newEnv(t, opts{})
			e.wantDeny(e.exchangeClaims(seedClaims(seedWF), nil, "org-admin", []string{"old-repo"}, nil), 403, "SCOPE_EXCEEDS_POLICY")
			const lateID = int64(5000099)
			e.gh.AddRepo(9000+e.appIDs["org-admin"], core.Repo{ID: lateID, OwnerID: ownerID, Name: "late-repo", FullName: "leniva-ab/late-repo"})
			e.gh.SetRepoEmpty("leniva-ab/late-repo", true)
			e.wantOK(e.exchangeClaims(seedClaims(seedWF), nil, "org-admin", []string{"late-repo"}, nil))
			if ids, _ := e.gh.LastMint(); len(ids) != 1 || ids[0] != lateID {
				t.Fatalf("seed token for %v", ids)
			}
		})
	})

	t.Run("A-13", func(t *testing.T) { sweep(t) })
}

type edits map[string]func(string) string

// startRefused applies edits to the bundle archive, re-pins the result and checks that the
// broker refuses to load it with an error naming the guard.
func (e *env) startRefused(t *testing.T, archive []byte, guard string, ed edits) {
	t.Helper()
	tampered, sha := archive, ""
	for name, f := range ed {
		tampered, sha = tamper(t, tampered, name, f)
	}
	p := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if err := os.WriteFile(p, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := *e.cfg
	cfg.Owners = append([]config.OwnerConfig(nil), cfg.Owners...)
	cfg.Owners[0].BundlePath, cfg.Owners[0].BundleSHA256 = p, sha
	if _, err := app.LoadBundles(&cfg); err == nil || !strings.Contains(err.Error(), guard) {
		t.Fatalf("start: want an error naming %q, got %v", guard, err)
	}
}

// sweep is A-13: nothing secret may appear in audit records, response bodies or trace events.
func sweep(t *testing.T) {
	allMu.Lock()
	envs := append([]*env(nil), allEnvs...)
	allMu.Unlock()
	_, keyPEM := sharedKey(t)
	needles := map[string]bool{"PRIVATE KEY": true, string(keyPEM[:40]): true, "BEGIN RSA": true}
	// The base64 body of the key, as raw lines and in one piece.
	var body []string
	for _, l := range strings.Split(strings.TrimSpace(string(keyPEM)), "\n") {
		if !strings.HasPrefix(l, "-----") {
			body = append(body, l)
			needles[l] = true
		}
	}
	needles[strings.Join(body, "")] = true
	var toks, hooks, recs, bodies, stores int
	var surfaces []struct{ name, text string }
	for _, e := range envs {
		for _, tok := range e.gh.IssuedTokens() {
			needles[tok] = true
			toks++
		}
		e.mu.Lock()
		for _, tk := range e.oidcToks {
			needles[tk] = true
			needles[strings.Split(tk, ".")[2]] = true
		}
		for _, b := range e.bodies {
			if !b.delivered {
				surfaces = append(surfaces, struct{ name, text string }{"response body", string(b.raw)})
				bodies++
			}
		}
		e.mu.Unlock()
		for _, c := range e.clientSecrets {
			needles[string(c)] = true
		}
		e.f.mu.Lock()
		for _, w := range e.f.written {
			surfaces = append(surfaces, struct{ name, text string }{"store write", w})
			stores++
		}
		e.f.mu.Unlock()
		for _, s := range e.hookSec {
			needles[string(s)] = true
			hooks++
		}
		for _, r := range e.audit.Records() {
			b, _ := json.Marshal(r)
			surfaces = append(surfaces, struct{ name, text string }{"audit record", string(b)})
			recs++
		}
		b, _ := json.Marshal(e.rec.Events())
		surfaces = append(surfaces, struct{ name, text string }{"trace events", string(b)})
	}
	if toks == 0 || hooks == 0 || recs == 0 || bodies == 0 || stores == 0 {
		t.Fatalf("sweep is vacuous: %d tokens, %d webhook secrets, %d audit records, %d bodies, %d store writes", toks, hooks, recs, bodies, stores)
	}
	for _, s := range surfaces {
		for n := range needles {
			if n != "" && strings.Contains(s.text, n) {
				t.Fatalf("%s contains a secret (%d bytes, starts %.6q): %.200s", s.name, len(n), n, s.text)
			}
		}
	}
}
