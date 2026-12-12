package policy

import (
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var (
	now     = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	trusted = []RepoRef{{ID: 1000001, Name: "identity-broker-policy"}, {ID: 1000002, Name: "shared-workflows"}, {ID: 1000003, Name: "repo-templates"}}
)

const relWF = "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main"

func releaseRule() Rule {
	return Rule{
		Name:        "release-from-main",
		Match:       Match{JobWorkflowRef: relWF},
		Targets:     Targets{Kind: TargetSameRepository},
		Permissions: core.Permissions{"contents": "write"},
	}
}

func goodClaims() core.Claims {
	return core.Claims{
		RepositoryID: 3000001, Ref: "refs/heads/main", RefProtected: true, JobWorkflowRef: relWF,
		EventName: "push", RunnerEnvironment: "github-hosted",
	}
}

func TestMatchAllow(t *testing.T) {
	if ok, m := releaseRule().MatchClaims(goodClaims(), "release", trusted, now); !ok {
		t.Fatalf("denied by %q", m)
	}
}

func TestMatchDefaults(t *testing.T) {
	c := goodClaims()
	c.RefProtected = false
	if ok, m := releaseRule().MatchClaims(c, "release", trusted, now); ok || m != "protected_ref" {
		t.Fatalf("release with unprotected ref: ok=%v matcher=%q", ok, m)
	}
	reader := Rule{Name: "read", Targets: Targets{Kind: TargetOwnerRepos}, Permissions: core.Permissions{"contents": "read"}}
	if ok, m := reader.MatchClaims(c, "reader", trusted, now); !ok {
		t.Fatalf("reader with unprotected ref denied by %q", m)
	}
	gov := releaseRule()
	if ok, m := gov.MatchClaims(c, "governance", trusted, now); !ok {
		t.Fatalf("governance does not require a protected ref: %q", m)
	}
	// explicit protected_ref: false switches the check off for any role
	off := releaseRule()
	f := false
	off.Match.ProtectedRef = &f
	if ok, m := off.MatchClaims(c, "release", trusted, now); !ok {
		t.Fatalf("explicit false denied by %q", m)
	}
	// explicit true re-enables it for reader
	on := reader
	tr := true
	on.Match.ProtectedRef = &tr
	if ok, m := on.MatchClaims(c, "reader", trusted, now); ok || m != "protected_ref" {
		t.Fatalf("explicit true on reader: ok=%v matcher=%q", ok, m)
	}
}

func TestMatchDefaultsOtherMatchers(t *testing.T) {
	c := goodClaims()
	c.RunnerEnvironment = "self-hosted"
	if ok, m := releaseRule().MatchClaims(c, "release", trusted, now); ok || m != "runner_environment" {
		t.Fatalf("self-hosted: ok=%v matcher=%q", ok, m)
	}
	c = goodClaims()
	c.Ref = "refs/heads/dev"
	if ok, m := releaseRule().MatchClaims(c, "release", trusted, now); ok || m != "ref" {
		t.Fatalf("default ref: ok=%v matcher=%q", ok, m)
	}
}

func TestMatchOrderAndNames(t *testing.T) {
	sha := "sha-pin"
	id := int64(3000001)
	r := releaseRule()
	r.Match = Match{
		RepositoryID: &id, JobWorkflowRef: relWF, JobWorkflowSHA: sha,
		WorkflowRef: "leniva-ab/app/.github/workflows/rel.yml@refs/heads/main", Environment: "production-release",
	}
	all := goodClaims()
	all.JobWorkflowSHA, all.WorkflowRef, all.Environment = sha, r.Match.WorkflowRef, "production-release"
	if ok, m := r.MatchClaims(all, "release", trusted, now); !ok {
		t.Fatalf("full match denied by %q", m)
	}
	// every single failure reports its own key
	breakers := []struct {
		matcher string
		mut     func(c *core.Claims)
	}{
		{"repository_id", func(c *core.Claims) { c.RepositoryID = 1 }},
		{"ref", func(c *core.Claims) { c.Ref = "refs/heads/x" }},
		{"protected_ref", func(c *core.Claims) { c.RefProtected = false }},
		{"job_workflow_ref", func(c *core.Claims) { c.JobWorkflowRef += "x" }},
		{"job_workflow_sha", func(c *core.Claims) { c.JobWorkflowSHA = "other" }},
		{"workflow_ref", func(c *core.Claims) { c.WorkflowRef = "other" }},
		{"event_name", func(c *core.Claims) { c.EventName = "pull_request" }},
		{"environment", func(c *core.Claims) { c.Environment = "staging" }},
		{"runner_environment", func(c *core.Claims) { c.RunnerEnvironment = "self-hosted" }},
	}
	for _, b := range breakers {
		c := all
		b.mut(&c)
		if ok, m := r.MatchClaims(c, "release", trusted, now); ok || m != b.matcher {
			t.Errorf("%s: ok=%v matcher=%q", b.matcher, ok, m)
		}
	}
	// with several failures, the first in table order is reported
	c := all
	c.Environment, c.Ref, c.RepositoryID = "staging", "refs/heads/x", 1
	if _, m := r.MatchClaims(c, "release", trusted, now); m != "repository_id" {
		t.Fatalf("first failing in table order: %q", m)
	}
	c = all
	c.Environment, c.EventName = "staging", "pull_request"
	if _, m := r.MatchClaims(c, "release", trusted, now); m != "event_name" {
		t.Fatalf("event_name before environment: %q", m)
	}
}

func TestMatchExactJobWorkflowRef(t *testing.T) {
	for _, bad := range []string{
		relWF + "x",
		"x" + relWF,
		"leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main/",
		"leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/dev",
		"LENIVA-AB/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main",
		"leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/ma*",
		"",
	} {
		c := goodClaims()
		c.JobWorkflowRef = bad
		if ok, m := releaseRule().MatchClaims(c, "release", trusted, now); ok || m != "job_workflow_ref" {
			t.Errorf("%q: ok=%v matcher=%q", bad, ok, m)
		}
	}
}

func TestMatchJobWorkflowRefRequired(t *testing.T) {
	r := releaseRule()
	r.Match.JobWorkflowRef = ""
	c := goodClaims()
	c.JobWorkflowRef = ""
	for _, role := range []string{"release", "pr-author", "org-admin", "governance", "reporter"} {
		if ok, m := r.MatchClaims(c, role, trusted, now); ok || m != "job_workflow_ref" {
			t.Errorf("%s: ok=%v matcher=%q", role, ok, m)
		}
	}
	// reader needs none
	if ok, m := r.MatchClaims(c, "reader", trusted, now); !ok {
		t.Errorf("reader: denied by %q", m)
	}
}

func TestUntrustedWorkflowRepo(t *testing.T) {
	// A-31 second line of defence: even a rule that slipped past LoadDir never matches.
	const evil = "leniva-ab/evil/.github/workflows/release-tag.yml@refs/heads/main"
	r := releaseRule()
	r.Match.JobWorkflowRef = evil
	c := goodClaims()
	c.JobWorkflowRef = evil
	if ok, m := r.MatchClaims(c, "release", trusted, now); ok || m != "job_workflow_ref" {
		t.Fatalf("ok=%v matcher=%q", ok, m)
	}
	if ok, _ := r.MatchClaims(c, "release", nil, now); ok {
		t.Fatal("no trusted repositories must deny")
	}
}

func TestRefGlob(t *testing.T) {
	r := releaseRule()
	r.Match.Ref = "refs/tags/v*"
	r.Match.ProtectedRef = new(bool)
	cases := []struct {
		ref  string
		want bool
	}{
		{"refs/tags/v1.2.3", true},
		{"refs/tags/v", true},
		{"refs/tags/v1/evil", false}, // * never crosses a slash
		{"refs/tags/x1", false},
		{"refs/heads/v1", false},
		{"refs/heads/main", false},
		{"refs/heads/main-evil", false},
		{"refs/tags/", false},
		{"", false},
	}
	for _, tc := range cases {
		c := goodClaims()
		c.Ref = tc.ref
		ok, m := r.MatchClaims(c, "release", trusted, now)
		if ok != tc.want {
			t.Errorf("%q: ok=%v want %v (matcher %q)", tc.ref, ok, tc.want, m)
		}
		if !ok && m != "ref" {
			t.Errorf("%q: matcher %q", tc.ref, m)
		}
	}
	// exact default does not glob
	d := releaseRule()
	c := goodClaims()
	c.Ref = "refs/heads/main-evil"
	if ok, _ := d.MatchClaims(c, "release", trusted, now); ok {
		t.Fatal("default ref matched main-evil")
	}
	c.Ref = "refs/heads/main2"
	if ok, _ := d.MatchClaims(c, "release", trusted, now); ok {
		t.Fatal("default ref matched a longer ref")
	}
}

func TestEventDefault(t *testing.T) {
	r := releaseRule()
	for _, ev := range []string{"push", "workflow_dispatch"} {
		c := goodClaims()
		c.EventName = ev
		if ok, m := r.MatchClaims(c, "release", trusted, now); !ok {
			t.Errorf("%s denied by %q", ev, m)
		}
	}
	for _, ev := range []string{"pull_request_target", "pull_request", "schedule", ""} {
		c := goodClaims()
		c.EventName = ev
		if ok, m := r.MatchClaims(c, "release", trusted, now); ok || m != "event_name" {
			t.Errorf("%q: ok=%v matcher=%q", ev, ok, m)
		}
	}
	// A-10: allowed only when the rule lists it
	r.Match.EventName = []string{"pull_request_target"}
	c := goodClaims()
	c.EventName = "pull_request_target"
	if ok, m := r.MatchClaims(c, "release", trusted, now); !ok {
		t.Fatalf("listed event denied by %q", m)
	}
	c.EventName = "push"
	if ok, m := r.MatchClaims(c, "release", trusted, now); ok || m != "event_name" {
		t.Fatalf("override replaces the default: ok=%v matcher=%q", ok, m)
	}
}

func TestExpiry(t *testing.T) {
	r := releaseRule()
	past := now.Add(-time.Second)
	r.ExpiresAt = &past
	if ok, m := r.MatchClaims(goodClaims(), "release", trusted, now); ok || m != "expires_at" {
		t.Fatalf("expired: ok=%v matcher=%q", ok, m)
	}
	// expires_at is checked before every other matcher
	c := goodClaims()
	c.RepositoryID = 1
	id := int64(2)
	r.Match.RepositoryID = &id
	if _, m := r.MatchClaims(c, "release", trusted, now); m != "expires_at" {
		t.Fatalf("expiry first: %q", m)
	}
	at := now
	r.ExpiresAt = &at
	if ok, _ := r.MatchClaims(goodClaims(), "release", trusted, now); ok {
		t.Fatal("rule expires at its timestamp")
	}
	future := now.Add(time.Hour)
	r.ExpiresAt = &future
	r.Match.RepositoryID = nil
	if ok, m := r.MatchClaims(goodClaims(), "release", trusted, now); !ok {
		t.Fatalf("unexpired denied by %q", m)
	}
}

func TestInBrokerRolesNeverMatchClaims(t *testing.T) {
	r := Rule{Name: "x", Targets: Targets{Kind: TargetOwnerRepos}, Permissions: core.Permissions{"contents": "read"}}
	for _, role := range []string{"deps-approve", "deps-merge", "deploy-gate", "unknown-role", ""} {
		if ok, _ := r.MatchClaims(goodClaims(), role, trusted, now); ok {
			t.Errorf("%q matched OIDC claims", role)
		}
	}
}

func gateRule() Rule {
	return Rule{
		Name:         "gate",
		Targets:      Targets{Kind: TargetListed, Repositories: []RepoRef{{ID: 2000002, Name: "platform-app"}}},
		Environments: []string{"production"},
		Permissions:  core.Permissions{"deployments": "write"},
	}
}

func TestMatchDeployment(t *testing.T) {
	r := gateRule()
	if ok, m := r.MatchDeployment(2000002, "refs/heads/main", "production", now); !ok {
		t.Fatalf("denied by %q", m)
	}
	tests := []struct {
		name    string
		repo    int64
		ref     string
		env     string
		matcher string
	}{
		{"wrong repo", 1, "refs/heads/main", "production", "targets"},
		{"wrong ref", 2000002, "refs/heads/dev", "production", "ref"},
		{"main-evil", 2000002, "refs/heads/main-evil", "production", "ref"},
		{"wrong env", 2000002, "refs/heads/main", "staging", "environment"},
		{"empty env", 2000002, "refs/heads/main", "", "environment"},
	}
	for _, tt := range tests {
		if ok, m := r.MatchDeployment(tt.repo, tt.ref, tt.env, now); ok || m != tt.matcher {
			t.Errorf("%s: ok=%v matcher=%q", tt.name, ok, m)
		}
	}

	id := int64(7)
	byID := gateRule()
	byID.Match.RepositoryID = &id
	byID.Targets = Targets{Kind: TargetSameRepository}
	if ok, m := byID.MatchDeployment(7, "refs/heads/main", "production", now); !ok {
		t.Fatalf("repository_id denied by %q", m)
	}
	if ok, m := byID.MatchDeployment(8, "refs/heads/main", "production", now); ok || m != "repository_id" {
		t.Fatalf("ok=%v matcher=%q", ok, m)
	}
	noList := gateRule()
	noList.Targets = Targets{Kind: TargetOwnerRepos}
	if ok, m := noList.MatchDeployment(2000002, "refs/heads/main", "production", now); ok || m != "targets" {
		t.Fatalf("owner-repositories without repository_id: ok=%v matcher=%q", ok, m)
	}

	tag := gateRule()
	tag.Match.Ref = "refs/tags/v*"
	if ok, m := tag.MatchDeployment(2000002, "refs/tags/v1.0.0", "production", now); !ok {
		t.Fatalf("tag denied by %q", m)
	}
	if ok, _ := tag.MatchDeployment(2000002, "refs/tags/v1/x", "production", now); ok {
		t.Fatal("glob crossed a slash")
	}

	past := now.Add(-time.Second)
	exp := gateRule()
	exp.ExpiresAt = &past
	if ok, m := exp.MatchDeployment(1, "x", "y", now); ok || m != "expires_at" {
		t.Fatalf("ok=%v matcher=%q", ok, m)
	}
}

func TestActiveFreeze(t *testing.T) {
	from := now.Add(-time.Hour)
	to := now.Add(time.Hour)
	p := RolePolicy{Freezes: []Freeze{
		{From: from, To: to, Reason: "prod", Environments: []string{"production"}},
		{From: now.Add(2 * time.Hour), To: now.Add(3 * time.Hour), Reason: "later"},
	}}
	if f, ok := p.ActiveFreeze("production", now); !ok || f.Reason != "prod" {
		t.Fatalf("inside: %+v %v", f, ok)
	}
	if _, ok := p.ActiveFreeze("staging", now); ok {
		t.Fatal("env filter ignored")
	}
	if _, ok := p.ActiveFreeze("production", from.Add(-time.Second)); ok {
		t.Fatal("before window")
	}
	if _, ok := p.ActiveFreeze("production", from); !ok {
		t.Fatal("From is inclusive")
	}
	if _, ok := p.ActiveFreeze("production", to); ok {
		t.Fatal("To is exclusive")
	}
	if f, ok := p.ActiveFreeze("anything", now.Add(150*time.Minute)); !ok || f.Reason != "later" {
		t.Fatal("empty environments covers all")
	}
}
