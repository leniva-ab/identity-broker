package webhook_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	gateAppID  = "103"
	adminAppID = "104"
	gateDepID  = int64(55)
	gateRunURL = "/repos/leniva-ab/service-a/actions/runs/1/deployment_protection_rule"
	gateEnv    = "production"
	gateSuite  = int64(500)
)

var gateSHA = strings.Repeat("2", 40)

type gateOpts struct {
	payloadEnv string
	deployment *core.Deployment
	rules      []string
	checks     []core.CheckRun
	noChecks   bool
	freeze     bool
	envNoRule  bool
	failPath   string
	callback   string
	head       string // "" = the deployed SHA; "none" = branch missing
}

// gate builds a fixture whose deployment satisfies every check, then lets the case break one.
func (f *fx) gate(mut func(*gateOpts)) *httptest.ResponseRecorder {
	f.t.Helper()
	o := gateOpts{
		payloadEnv: gateEnv,
		deployment: &core.Deployment{ID: gateDepID, Ref: "main", SHA: gateSHA, Environment: gateEnv},
		rules:      []string{"pull_request"},
		checks:     []core.CheckRun{{Name: "ci", Status: "completed", Conclusion: "success"}, {Name: "lint", Status: "completed", Conclusion: "skipped"}},
	}
	if mut != nil {
		mut(&o)
	}
	rp := f.bundle.Policies["deploy-gate"]
	rp.Rules[0].Targets = policy.Targets{Kind: policy.TargetListed, Repositories: []policy.RepoRef{{ID: repoID, Name: "service-a"}}}
	if o.freeze {
		now := time.Now()
		rp.Freezes = append(rp.Freezes, policy.Freeze{From: now.Add(-time.Hour), To: now.Add(time.Hour), Reason: "x", Environments: []string{o.payloadEnv}})
	}
	f.bundle.Policies["deploy-gate"] = rp
	if o.deployment != nil {
		f.gh.SetDeployment(repoName, *o.deployment)
		branch := strings.TrimPrefix(o.deployment.Ref, "refs/heads/")
		f.gh.SetRules(repoName, branch, o.rules)
		switch o.head {
		case "":
			f.gh.SetBranch(repoName, branch, o.deployment.SHA)
		case "none":
		default:
			f.gh.SetBranch(repoName, branch, o.head)
		}
		f.gh.SetRun(repoName, 1, gateSuite)
		if !o.noChecks {
			own := core.CheckRun{Name: "deploy", Status: "waiting", CheckSuiteID: gateSuite}
			f.gh.SetCheckRuns(repoName, o.deployment.SHA, append(slices.Clone(o.checks), own))
		}
	}
	if o.failPath != "" {
		f.gh.FailNext(o.failPath, 500)
	}
	cb := gateRunURL
	if o.callback != "" {
		cb = o.callback
	}
	body, _ := json.Marshal(map[string]any{
		"action":                  "requested",
		"environment":             o.payloadEnv,
		"deployment_callback_url": f.gh.URL + cb,
		"deployment":              map[string]any{"id": gateDepID, "ref": "forged", "sha": strings.Repeat("9", 40), "environment": "forged"},
		"installation":            map[string]any{"id": 9103, "account": map[string]any{"id": ownerID}},
		"repository":              map[string]any{"id": repoID, "full_name": repoName},
	})
	return f.sendBody(opts{appID: gateAppID, event: "deployment_protection_rule"}, body)
}

func (f *fx) answers() []map[string]any {
	var out []map[string]any
	for _, r := range f.gh.Requests() {
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/deployment_protection_rule") {
			b, _ := r.Body.(map[string]any)
			out = append(out, b)
		}
	}
	return out
}

func (f *fx) lastWebhook() map[string]any {
	rs := f.webhookRecords()
	if len(rs) == 0 {
		f.t.Fatal("no webhook audit record")
	}
	return rs[len(rs)-1].Detail
}

func TestDeployGateRejects(t *testing.T) {
	cases := []struct {
		name   string
		mut    func(*gateOpts)
		reason string
	}{
		{"unprotected ref", func(o *gateOpts) { o.rules = nil }, "ref not protected"},
		{"failed check", func(o *gateOpts) {
			o.checks = []core.CheckRun{{Name: "ci", Status: "completed", Conclusion: "success"}, {Name: "lint", Status: "completed", Conclusion: "failure"}}
		}, "checks not successful"},
		{"failed job in the requesting suite", func(o *gateOpts) {
			o.checks = []core.CheckRun{{Name: "ci", Status: "completed", Conclusion: "success"},
				{Name: "build", Status: "completed", Conclusion: "failure", CheckSuiteID: gateSuite}}
		}, "checks not successful"},
		{"check still running", func(o *gateOpts) { o.checks = []core.CheckRun{{Name: "ci", Status: "in_progress"}} }, "checks not successful"},
		{"no check runs", func(o *gateOpts) { o.checks = nil }, "no check runs"},
		{"no matching environment rule", func(o *gateOpts) {
			o.payloadEnv = "staging"
			o.deployment.Environment = "staging"
		}, "no matching rule"},
		{"active freeze", func(o *gateOpts) { o.freeze = true }, "change freeze active"},
		{"api error", func(o *gateOpts) { o.failPath = "/repos/leniva-ab/service-a/deployments/55" }, "lookup failed"},
		{"deployment missing", func(o *gateOpts) { o.deployment = nil }, "lookup failed"},
		{"branch moved past deployed sha", func(o *gateOpts) { o.head = strings.Repeat("7", 40) }, "ref not at deployed commit"},
		{"branch missing (tag named like a branch)", func(o *gateOpts) { o.head = "none" }, "lookup failed"},
		{"ref is a commit sha", func(o *gateOpts) { o.deployment.Ref = gateSHA }, "ref is a commit"},
		{"run lookup fails", func(o *gateOpts) { o.failPath = "/repos/leniva-ab/service-a/actions/runs/1" }, "lookup failed"},
		{"malformed callback url", func(o *gateOpts) {
			o.callback = "/repos/leniva-ab/service-a/actions/runs/01/deployment_protection_rule"
		}, "invalid callback"},
		{"callback for another repository", func(o *gateOpts) { o.callback = "/repos/leniva-ab/service-b/actions/runs/1/deployment_protection_rule" }, "invalid callback"},
		{"tag deployment", func(o *gateOpts) { o.deployment.Ref = "refs/tags/v1.0.0" }, "tag deployments unsupported"},
		{"environment mismatch", func(o *gateOpts) { o.payloadEnv = "staging" }, "environment mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			if w := f.gate(tc.mut); w.Code != 200 {
				t.Fatalf("status = %d", w.Code)
			}
			ans := f.answers()
			if len(ans) != 1 || ans[0]["state"] != "rejected" || ans[0]["comment"] == "" || ans[0]["comment"] == nil {
				t.Fatalf("answers = %v", ans)
			}
			d := f.lastWebhook()
			if d["outcome"] != "rejected" || d["reason"] != tc.reason {
				t.Fatalf("detail = %v, want reason %q", d, tc.reason)
			}
			if !f.allTokensRevoked() {
				t.Fatal("token left valid")
			}
		})
	}
}

func TestDeployGateApprovesOnlyWhenBranchHeadIsDeployedSHA(t *testing.T) {
	f := newFx(t)
	f.gate(func(o *gateOpts) { o.head = gateSHA })
	if ans := f.answers(); len(ans) != 1 || ans[0]["state"] != "approved" {
		t.Fatalf("answers = %v", ans)
	}
}

func TestDeployGateMintFailureRejectsInAudit(t *testing.T) {
	f := newFx(t)
	f.gate(func(o *gateOpts) { o.failPath = "/app/installations/9103/access_tokens" })
	if len(f.answers()) != 0 {
		t.Fatal("answered without a token")
	}
	d := f.lastWebhook()
	if d["outcome"] != "rejected" || d["reason"] != "token unavailable" || d["answered"] != false {
		t.Fatalf("detail = %v", d)
	}
}

func TestDeployGateAnswerFailureAudited(t *testing.T) {
	f := newFx(t)
	f.gate(func(o *gateOpts) { o.failPath = gateRunURL })
	d := f.lastWebhook()
	if d["answered"] != false {
		t.Fatalf("answer failure not audited: %v", d)
	}
}

func TestDeployGateApproves(t *testing.T) {
	f := newFx(t)
	f.gate(nil)
	ans := f.answers()
	if len(ans) != 1 || ans[0]["state"] != "approved" || ans[0]["environment_name"] != gateEnv {
		t.Fatalf("answers = %v", ans)
	}
	d := f.lastWebhook()
	if d["outcome"] != "approved" {
		t.Fatalf("detail = %v", d)
	}
	ids, perms := f.gh.LastMint()
	if len(ids) != 1 || ids[0] != repoID || perms["deployments"] != "write" || perms["actions"] != "read" || perms["checks"] != "read" || len(perms) != 3 {
		t.Fatalf("mint = %v %v", ids, perms)
	}
	for _, r := range f.gh.Requests() {
		if strings.Contains(r.Path, "forged") {
			t.Fatalf("payload hint trusted: %v", r)
		}
	}
	if !f.allTokensRevoked() {
		t.Fatal("token left valid")
	}
}

func TestDeployGateIgnoresOtherActions(t *testing.T) {
	f := newFx(t)
	body, _ := json.Marshal(map[string]any{
		"action": "other", "installation": map[string]any{"account": map[string]any{"id": ownerID}},
	})
	f.sendBody(opts{appID: gateAppID, event: "deployment_protection_rule"}, body)
	if len(f.answers()) != 0 {
		t.Fatal("answered")
	}
}

// guardrail

func (f *fx) alerts() []core.AuditRecord {
	var out []core.AuditRecord
	for _, r := range f.au.Records() {
		if r.Kind == "alert" {
			out = append(out, r)
		}
	}
	return out
}

// writes counts requests that change GitHub state, other than minting and revoking tokens.
func (f *fx) ghWrites() []string {
	var out []string
	for _, r := range f.gh.Requests() {
		if r.Method == "GET" {
			continue
		}
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/access_tokens") || r.Method == "DELETE" && r.Path == "/installation/token" {
			continue
		}
		out = append(out, r.Method+" "+r.Path)
	}
	return out
}

func (f *fx) setRules(role string, rules ...policy.Rule) {
	rp := f.bundle.Policies[role]
	rp.Rules = rules
	f.bundle.Policies[role] = rp
}

func (f *fx) clearRules() {
	for role := range f.bundle.Policies {
		f.setRules(role)
	}
}

func listed(ids ...int64) policy.Targets {
	t := policy.Targets{Kind: policy.TargetListed}
	for _, id := range ids {
		t.Repositories = append(t.Repositories, policy.RepoRef{ID: id, Name: map[int64]string{repoID: "service-a", 3000002: "service-b", 3000003: "service-c"}[id]})
	}
	return t
}

func (f *fx) ruleset(action string, id int64, repoScoped bool) {
	f.t.Helper()
	p := map[string]any{
		"action":             action,
		"repository_ruleset": map[string]any{"id": id},
		"organization":       map[string]any{"login": "leniva-ab"},
		"installation":       map[string]any{"id": 9104, "app_id": 104, "account": map[string]any{"id": ownerID}},
	}
	if repoScoped {
		p["repository"] = map[string]any{"id": repoID, "full_name": repoName}
	}
	body, _ := json.Marshal(p)
	f.sendBody(opts{appID: adminAppID, event: "repository_ruleset"}, body)
}

func (f *fx) installed(appID int64, added ...int64) {
	f.t.Helper()
	repos := []map[string]any{}
	for _, id := range added {
		repos = append(repos, map[string]any{"id": id, "full_name": "leniva-ab/r" + strconv.FormatInt(id, 10)})
	}
	body, _ := json.Marshal(map[string]any{
		"action":             "added",
		"repositories_added": repos,
		"installation":       map[string]any{"id": 9104, "app_id": appID, "account": map[string]any{"id": ownerID}},
	})
	f.sendBody(opts{appID: adminAppID, event: "installation_repositories"}, body)
}

func alertKinds(rs []core.AuditRecord) []string {
	var out []string
	for _, r := range rs {
		k, _ := r.Detail["alert"].(string)
		out = append(out, k)
	}
	return out
}

func TestGuardrailAlerts(t *testing.T) {
	protectedMain := policy.Rule{Name: "r", Match: policy.Match{Ref: "refs/heads/main"}, Targets: listed(repoID)}

	t.Run("unexpected bypass actor", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.gh.SetRuleset("leniva-ab", 77, []core.BypassActor{
			{ActorType: "Integration", ActorID: 100}, {ActorType: "OrganizationAdmin", ActorID: 1},
			{ActorType: "Integration", ActorID: 999}, {ActorType: "RepositoryRole", ActorID: 5},
		})
		f.ruleset("created", 77, false)
		if got := alertKinds(f.alerts()); len(got) != 2 || got[0] != "unexpected_bypass_actor" {
			t.Fatalf("alerts = %v", f.alerts())
		}
		if w := f.ghWrites(); len(w) != 0 {
			t.Fatalf("writes = %v", w)
		}
		_, perms := f.gh.LastMint()
		if len(perms) != 1 || perms["organization_administration"] != "read" {
			t.Fatalf("perms = %v", perms)
		}
	})

	t.Run("only registered Apps may bypass", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.gh.SetRuleset("leniva-ab", 77, []core.BypassActor{{ActorType: "Integration", ActorID: mergeAppID}})
		f.ruleset("created", 77, false)
		if got := alertKinds(f.alerts()); len(got) != 0 {
			t.Fatalf("registered App raised %v", got)
		}
		reg, _, _ := f.st.GetRegistration(context.Background(), ownerID, "deps-merge")
		reg.Status = "IMPORT_FAILED"
		if err := f.st.PutRegistration(context.Background(), reg); err != nil {
			t.Fatal(err)
		}
		f.ruleset("edited", 77, false)
		if got := alertKinds(f.alerts()); len(got) != 1 || got[0] != "unexpected_bypass_actor" {
			t.Fatalf("unregistered App alerts = %v", got)
		}
	})

	t.Run("repository scoped ruleset", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.gh.SetRuleset(repoName, 78, []core.BypassActor{{ActorType: "Team", ActorID: 3}})
		f.ruleset("created", 78, true)
		if len(f.alerts()) != 1 {
			t.Fatalf("alerts = %v", f.alerts())
		}
		_, perms := f.gh.LastMint()
		if perms["administration"] != "read" || len(perms) != 1 {
			t.Fatalf("perms = %v", perms)
		}
	})

	t.Run("unreadable ruleset alerts", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.ruleset("created", 404, false)
		if len(f.alerts()) != 1 {
			t.Fatalf("alerts = %v", f.alerts())
		}
	})

	t.Run("lost protection", func(t *testing.T) {
		for _, action := range []string{"edited", "deleted"} {
			f := newFx(t)
			f.clearRules()
			f.gh.SetRuleset("leniva-ab", 77, nil)
			glob := policy.Rule{Name: "g", Match: policy.Match{Ref: "refs/heads/release/*"}, Targets: listed(repoID)}
			off := false
			unprot := policy.Rule{Name: "u", Match: policy.Match{Ref: "refs/heads/dev", ProtectedRef: &off}, Targets: listed(repoID)}
			anyRepo := policy.Rule{Name: "o", Match: policy.Match{Ref: "refs/heads/main"}, Targets: policy.Targets{Kind: policy.TargetOwnerRepos}}
			f.setRules("release", protectedMain, glob, unprot, anyRepo)
			f.setRules("pr-author", protectedMain)
			f.ruleset(action, 77, false)
			if got := alertKinds(f.alerts()); len(got) != 1 || got[0] != "protection_lost" {
				t.Fatalf("%s: alerts = %v", action, f.alerts())
			}
			n := 0
			for _, r := range f.gh.Requests() {
				if strings.Contains(r.Path, "/rules/branches/") {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%s: protection lookups = %d, want 1", action, n)
			}
			if w := f.ghWrites(); len(w) != 0 {
				t.Fatalf("writes = %v", w)
			}
		}
	})

	t.Run("protection check api error alerts", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.setRules("release", protectedMain)
		f.gh.SetRules(repoName, "main", []string{"deletion"})
		f.gh.FailNext("/repos/leniva-ab/service-a/rules/branches/main", 500)
		f.ruleset("deleted", 77, false)
		if len(f.alerts()) != 1 {
			t.Fatalf("alerts = %v", f.alerts())
		}
	})

	t.Run("protection read falls back to another role, then one alert for the rest", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		// service-c is installed for deploy-gate only; 3000008 and 3000009 for nobody.
		f.gh.AddRepo(9103, core.Repo{ID: 3000003, OwnerID: ownerID, Name: "service-c", FullName: "leniva-ab/service-c"})
		f.gh.SetRules("leniva-ab/service-c", "main", []string{"deletion"})
		f.setRules("release",
			policy.Rule{Name: "c", Match: policy.Match{Ref: "refs/heads/main"}, Targets: listed(3000003)},
			policy.Rule{Name: "x", Match: policy.Match{Ref: "refs/heads/main"}, Targets: listed(3000008, 3000009)},
			policy.Rule{Name: "y", Match: policy.Match{Ref: "refs/heads/dev"}, Targets: listed(3000009)})
		f.ruleset("deleted", 77, false)
		got := f.alerts()
		if len(got) != 1 || got[0].Detail["alert"] != "protection_unverifiable" {
			t.Fatalf("alerts = %v", got)
		}
		ids, _ := got[0].Detail["repository_ids"].([]int64)
		if len(ids) != 2 || ids[0] != 3000008 || ids[1] != 3000009 {
			t.Fatalf("repository_ids = %v", got[0].Detail["repository_ids"])
		}
		if _, perms := f.gh.LastMint(); len(perms) != 1 || perms["metadata"] != "read" {
			t.Fatalf("perms = %v", perms)
		}
	})

	t.Run("policy repository is never allowed, real org-admin policy", func(t *testing.T) {
		f := newFx(t)
		f.cfg.Owners[0].PolicyRepositoryID = 3000002
		f.installed(104, 3000002, 3000009)
		got := f.alerts()
		if len(got) != 1 || got[0].Detail["repository_id"] != int64(3000002) {
			t.Fatalf("alerts = %v", got)
		}
	})

	t.Run("empty-repository rule allows only empty repositories", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.setRules("org-admin",
			policy.Rule{Name: "l", Targets: listed(repoID)},
			policy.Rule{Name: "seed", Targets: policy.Targets{Kind: policy.TargetEmptyRepository}})
		f.gh.AddRepo(9104, core.Repo{ID: 3000009, OwnerID: ownerID, Name: "r3000009", FullName: "leniva-ab/r3000009"})
		f.gh.SetRepoEmpty("leniva-ab/r3000009", true)
		f.gh.SetRepoEmpty("leniva-ab/r3000002", false)
		f.installed(104, repoID, 3000009, 3000002)
		got := f.alerts()
		if len(got) != 1 || got[0].Detail["repository_id"] != int64(3000002) {
			t.Fatalf("alerts = %v", got)
		}
		if w := f.ghWrites(); len(w) != 0 {
			t.Fatalf("writes = %v", w)
		}
	})

	t.Run("unexpected installation repository", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.setRules("org-admin", policy.Rule{Name: "r", Targets: listed(repoID)})
		f.installed(104, repoID, 3000002, 3000009)
		got := f.alerts()
		if len(got) != 2 {
			t.Fatalf("alerts = %v", got)
		}
		if w := f.ghWrites(); len(w) != 0 {
			t.Fatalf("writes = %v", w)
		}
	})

	t.Run("owner-wide role allows any repository", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.setRules("org-admin", policy.Rule{Name: "r", Targets: policy.Targets{Kind: policy.TargetOwnerRepos}})
		f.installed(104, 3000009)
		if len(f.alerts()) != 0 {
			t.Fatalf("alerts = %v", f.alerts())
		}
	})

	t.Run("clean events give no alert", func(t *testing.T) {
		f := newFx(t)
		f.clearRules()
		f.setRules("release", protectedMain)
		f.setRules("org-admin", policy.Rule{Name: "r", Targets: listed(repoID)})
		f.gh.SetRules(repoName, "main", []string{"pull_request"})
		f.gh.SetRuleset("leniva-ab", 77, []core.BypassActor{{ActorType: "Integration", ActorID: 101}, {ActorType: "OrganizationAdmin", ActorID: 1}})
		f.ruleset("edited", 77, false)
		f.ruleset("deleted", 77, false)
		f.installed(104, repoID)
		if len(f.alerts()) != 0 {
			t.Fatalf("alerts = %v", f.alerts())
		}
		if w := f.ghWrites(); len(w) != 0 {
			t.Fatalf("writes = %v", w)
		}
		if !f.allTokensRevoked() {
			t.Fatal("token left valid")
		}
	})
}
