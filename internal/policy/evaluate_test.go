package policy

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var testNow = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func loadValid(t *testing.T) *Bundle {
	t.Helper()
	b, err := LoadDir(validDir)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func releaseClaims() core.Claims {
	return core.Claims{
		RepositoryOwnerID: 9000001, RepositoryID: 3000001, Ref: "refs/heads/main", RefProtected: true,
		JobWorkflowRef: relWF, EventName: "push", Environment: "production-release",
		RunnerEnvironment: "github-hosted",
	}
}

func brokerErr(t *testing.T, err *core.BrokerError, status int, reason core.Reason, matcher string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %d %s, got allow", status, reason)
	}
	if err.Status != status || err.Reason != reason || err.Matcher != matcher {
		t.Fatalf("got %d %s %q, want %d %s %q", err.Status, err.Reason, err.Matcher, status, reason, matcher)
	}
}

func TestEvaluateFirstMatch(t *testing.T) {
	b := loadValid(t)
	r, err := b.Evaluate(releaseClaims(), core.TokenRequest{Role: "release"}, testNow)
	if err != nil || r.Name != "release-from-main" {
		t.Fatalf("got %v %v", r, err)
	}
	// both rules match on this ref once the first rule's pattern is widened
	p := b.Policies["release"]
	p.Rules = append([]Rule{p.Rules[1], p.Rules[0]}, p.Rules...)
	b.Policies["release"] = p
	c := releaseClaims()
	c.Ref = "refs/tags/v1.0.0"
	r, err = b.Evaluate(c, core.TokenRequest{Role: "release"}, testNow)
	if err != nil || r.Name != "release-from-tag" {
		t.Fatalf("got %v %v", r, err)
	}
}

func TestEvaluateFurthestMatcher(t *testing.T) {
	b := loadValid(t)
	c := releaseClaims()
	c.Environment = "staging"
	_, err := b.Evaluate(c, core.TokenRequest{Role: "release"}, testNow)
	brokerErr(t, err, 403, core.ReasonNoMatchingRule, "environment")

	c = releaseClaims()
	c.RefProtected = false
	_, err = b.Evaluate(c, core.TokenRequest{Role: "release"}, testNow)
	brokerErr(t, err, 403, core.ReasonNoMatchingRule, "protected_ref")
}

func TestEvaluateScope(t *testing.T) {
	b := loadValid(t)
	req := core.TokenRequest{Role: "release", Permissions: core.Permissions{"contents": "read"}}
	if r, err := b.Evaluate(releaseClaims(), req, testNow); err != nil || r == nil {
		t.Fatalf("narrower request: %v", err)
	}
	for _, p := range []core.Permissions{
		{"contents": "admin"}, {"issues": "read"}, {"contents": "bogus"},
	} {
		_, err := b.Evaluate(releaseClaims(), core.TokenRequest{Role: "release", Permissions: p}, testNow)
		brokerErr(t, err, 403, core.ReasonScopeExceedsPolicy, "")
	}
}

func TestUnknownRole(t *testing.T) {
	b := loadValid(t)
	_, err := b.Evaluate(releaseClaims(), core.TokenRequest{Role: "nope"}, testNow)
	brokerErr(t, err, 400, core.ReasonUnknownRole, "")
}

func TestEvaluateInBrokerRoles(t *testing.T) {
	b := loadValid(t)
	for _, role := range []string{"deps-approve", "deps-merge", "deploy-gate"} {
		_, err := b.Evaluate(releaseClaims(), core.TokenRequest{Role: role}, testNow)
		brokerErr(t, err, 403, core.ReasonNoMatchingRule, "role")
	}
}

func TestClaimsFromMap(t *testing.T) {
	c, err := claimsFromMap(map[string]any{
		"repository_id": 12, "repository_owner_id": "34", "ref_protected": "true",
		"ref": "refs/heads/main", "event_name": "push",
	})
	if err != nil || c.RepositoryID != 12 || c.RepositoryOwnerID != 34 || !c.RefProtected || c.Ref != "refs/heads/main" {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = claimsFromMap(map[string]any{"repository_id": float64(7), "ref_protected": false})
	if err != nil || c.RepositoryID != 7 || c.RefProtected {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range []map[string]any{
		{"repository_id": "12x"}, {"repository_id": 1.5}, {"ref_protected": "yes"},
		{"ref": 5}, {"bogus": "x"},
	} {
		if _, err := claimsFromMap(bad); err == nil {
			t.Fatalf("want error for %v", bad)
		}
	}
}

func TestRunCasesTemplate(t *testing.T) {
	b := loadValid(t)
	res := b.RunCases(testNow)
	if len(res) == 0 {
		t.Fatal("no results")
	}
	for _, r := range res {
		if !r.Pass {
			t.Errorf("%s/%s: got %s", r.Role, r.Name, r.Got)
		}
	}
}

func TestRunCasesDetectsWrong(t *testing.T) {
	b := loadValid(t)
	cs := b.Cases["release"]
	cs[0].Expect = "deny"
	cs[0].Reason = "NO_MATCHING_RULE"
	cs[1].Matcher = "ref"
	b.Cases["release"] = cs
	fails := 0
	for _, r := range b.RunCases(testNow) {
		if !r.Pass {
			fails++
		}
	}
	if fails != 2 {
		t.Fatalf("fails = %d, want 2", fails)
	}
}

func TestRunCasesInBroker(t *testing.T) {
	b := loadValid(t)
	b.Cases["deploy-gate"] = []Case{
		{Name: "ok", Rule: "gate-production", Claims: map[string]any{"repository_id": 2000002, "ref": "refs/heads/main", "environment": "production"}, Expect: "allow"},
		{Name: "wrong env allow", Rule: "gate-production", Claims: map[string]any{"repository_id": 2000002, "ref": "refs/heads/main", "environment": "dev"}, Expect: "allow"},
		{Name: "env", Rule: "gate-production", Claims: map[string]any{"repository_id": 2000002, "ref": "refs/heads/main", "environment": "dev"}, Expect: "deny", Reason: "NO_MATCHING_RULE", Matcher: "environment"},
	}
	b.Cases["deps-approve"] = []Case{
		{Name: "ok", Rule: "approve-dependency-prs", Request: core.TokenRequest{Repositories: []string{"x"}}, Expect: "allow"},
	}
	for _, r := range b.RunCases(testNow) {
		if r.Name == "wrong env allow" {
			if r.Pass {
				t.Errorf("wrong-environment allow case must fail")
			}
			continue
		}
		if (r.Role == "deploy-gate" || r.Role == "deps-approve") && !r.Pass {
			t.Errorf("%s/%s: got %s", r.Role, r.Name, r.Got)
		}
	}
}

func TestExplainOutput(t *testing.T) {
	b := loadValid(t)
	c := releaseClaims()
	c.Environment = "staging"
	got := b.Explain(c, "release", testNow)
	want, err := os.ReadFile("testdata/explain.golden")
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(b.Explain(c, "nope", testNow), "unknown role") {
		t.Fatal("unknown role text")
	}
	if !strings.Contains(b.Explain(c, "deploy-gate", testNow), "inside the broker") {
		t.Fatal("in-broker text")
	}
}

func TestRolesJSONStable(t *testing.T) {
	b := loadValid(t)
	a, err := RolesJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := RolesJSON(b)
	if string(a) != string(a2) {
		t.Fatal("unstable")
	}
	want, err := os.ReadFile("testdata/roles.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(want) {
		t.Fatalf("got:\n%s", a)
	}
}

func TestRunCasesInvalidClaims(t *testing.T) {
	b := loadValid(t)
	b.Cases = map[string][]Case{"release": {
		{Name: "bad", Rule: "release-from-main", Claims: map[string]any{"repository_id": "x"}, Expect: "deny", Reason: "BAD_REQUEST"},
	}}
	res := b.RunCases(testNow)
	if len(res) != 1 || res[0].Pass || !strings.HasPrefix(res[0].Got, "invalid case: ") {
		t.Fatalf("%+v", res)
	}
}

func TestLoadRejectsDeployGateCaseWithoutClaims(t *testing.T) {
	d := copyDir(t, validDir)
	edit(t, d, "tests/deploy-gate/cases.yaml", "  claims: { repository_id: 2000002, ref: refs/heads/main, environment: production }\n  request: { repositories: [platform-app], permissions: { deployments: write, actions: read } }", "  request: { repositories: [platform-app], permissions: { deployments: write, actions: read } }")
	if _, err := LoadDir(d); err == nil || !strings.Contains(err.Error(), "needs claim") {
		t.Fatalf("err = %v", err)
	}
}
