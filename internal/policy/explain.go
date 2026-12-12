package policy

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Explain reports, for every rule of the role, whether it matches the claims or which
// matcher fails first, with the wanted and received value.
func (b *Bundle) Explain(c core.Claims, role string, now time.Time) string {
	if !isRole(role) {
		return fmt.Sprintf("unknown role %s\n", role)
	}
	if inBrokerRoles[role] {
		return fmt.Sprintf("role %s is decided inside the broker and never matches OIDC claims\n", role)
	}
	p, ok := b.Policies[role]
	if !ok {
		return fmt.Sprintf("no policy for role %s\n", role)
	}
	var sb strings.Builder
	for _, r := range p.Rules {
		ok, failed := r.MatchClaims(c, role, b.Owner.TrustedWorkflowRepositories, now)
		if ok {
			fmt.Fprintf(&sb, "rule %s: match\n", r.Name)
			continue
		}
		want, got := wantGot(r, failed, c, now)
		fmt.Fprintf(&sb, "rule %s: fails %s (want %s, got %s)\n", r.Name, failed, want, got)
	}
	return sb.String()
}

func wantGot(r Rule, matcher string, c core.Claims, now time.Time) (string, string) {
	m := r.Match
	switch matcher {
	case "expires_at":
		return "before " + r.ExpiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)
	case "repository_id":
		return strconv.FormatInt(*m.RepositoryID, 10), strconv.FormatInt(c.RepositoryID, 10)
	case "ref":
		return orDefault(m.Ref, "refs/heads/main"), c.Ref
	case "protected_ref":
		return "true", strconv.FormatBool(c.RefProtected)
	case "job_workflow_ref":
		return orDefault(m.JobWorkflowRef, "a pinned workflow in a trusted repository"), c.JobWorkflowRef
	case "job_workflow_sha":
		return m.JobWorkflowSHA, c.JobWorkflowSHA
	case "workflow_ref":
		return m.WorkflowRef, c.WorkflowRef
	case "event_name":
		ev := m.EventName
		if len(ev) == 0 {
			ev = defaultEvents
		}
		return strings.Join(ev, "|"), c.EventName
	case "environment":
		return m.Environment, c.Environment
	case "runner_environment":
		return orDefault(m.RunnerEnvironment, "github-hosted"), c.RunnerEnvironment
	}
	return "", ""
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
