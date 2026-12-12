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
