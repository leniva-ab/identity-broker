package policy

import (
	"path"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var defaultEvents = []string{"push", "workflow_dispatch"}

// MatchClaims reports whether claims satisfy the rule, and the YAML key of the first
// failing matcher in SPEC §5.2 table order (expires_at is checked first). Unknown or
// in-broker roles never match: fail closed.
func (r Rule) MatchClaims(c core.Claims, role string, trusted []RepoRef, now time.Time) (bool, string) {
	if !isRole(role) || inBrokerRoles[role] {
		return false, "role"
	}
	if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
		return false, "expires_at"
	}
	m := r.Match

	if m.RepositoryID != nil && c.RepositoryID != *m.RepositoryID {
		return false, "repository_id"
	}

	ref := m.Ref
	if ref == "" {
		ref = "refs/heads/main"
	}
	if ok, err := path.Match(ref, c.Ref); err != nil || !ok {
		return false, "ref"
	}

	if r.RequiresProtectedRef(role) && !c.RefProtected {
		return false, "protected_ref"
	}

	if !workflowRefOK(m.JobWorkflowRef, c.JobWorkflowRef, role, trusted) {
		return false, "job_workflow_ref"
	}
	if m.JobWorkflowSHA != "" && c.JobWorkflowSHA != m.JobWorkflowSHA {
		return false, "job_workflow_sha"
	}
	if m.WorkflowRef != "" && c.WorkflowRef != m.WorkflowRef {
		return false, "workflow_ref"
	}

	events := m.EventName
	if len(events) == 0 {
		events = defaultEvents
	}
	if !contains(events, c.EventName) {
		return false, "event_name"
	}

	if m.Environment != "" && c.Environment != m.Environment {
		return false, "environment"
	}

	runner := m.RunnerEnvironment
	if runner == "" {
		runner = "github-hosted"
	}
	if c.RunnerEnvironment != runner {
		return false, "runner_environment"
	}
	return true, ""
}

// RequiresProtectedRef is the rule's protected_ref match, or the role's default: every role
// except reader and governance needs a protected ref.
func (r Rule) RequiresProtectedRef(role string) bool {
	if r.Match.ProtectedRef != nil {
		return *r.Match.ProtectedRef
	}
	return role != "reader" && role != "governance"
}

func workflowRefOK(want, got, role string, trusted []RepoRef) bool {
	if want == "" {
		return !workflowRefRoles[role]
	}
	if got != want {
		return false
	}
	// <owner>/<repo>/...: the owner is implied by the bundle, so only the repo is checked.
	parts := strings.SplitN(want, "/", 3)
	if len(parts) < 3 {
		return false
	}
	for _, t := range trusted {
		if t.Name == parts[1] {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// MatchDeployment evaluates a deploy-gate rule against a deployment (SPEC §9). The
// failed matcher is a YAML key.
func (r Rule) MatchDeployment(repoID int64, ref, env string, now time.Time) (bool, string) {
	if r.ExpiresAt != nil && !now.Before(*r.ExpiresAt) {
		return false, "expires_at"
	}
	if r.Match.RepositoryID != nil {
		if repoID != *r.Match.RepositoryID {
			return false, "repository_id"
		}
	} else {
		found := false
		if r.Targets.Kind == TargetListed {
			for _, t := range r.Targets.Repositories {
				if t.ID == repoID {
					found = true
				}
			}
		}
		if !found {
			return false, "targets"
		}
	}
	pat := r.Match.Ref
	if pat == "" {
		pat = "refs/heads/main"
	}
	if ok, err := path.Match(pat, ref); err != nil || !ok {
		return false, "ref"
	}
	if !contains(r.Environments, env) {
		return false, "environment"
	}
	return true, ""
}

// ActiveFreeze returns the freeze covering env at now (From <= now < To). An empty
// Environments list covers every environment.
func (p RolePolicy) ActiveFreeze(env string, now time.Time) (Freeze, bool) {
	for _, f := range p.Freezes {
		if now.Before(f.From) || !now.Before(f.To) {
			continue
		}
		if len(f.Environments) == 0 || contains(f.Environments, env) {
			return f, true
		}
	}
	return Freeze{}, false
}
