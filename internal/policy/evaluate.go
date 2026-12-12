package policy

import (
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// matcherOrder is the order MatchClaims checks matchers; a later failure means a
// rule got further.
var matcherOrder = []string{
	"role", "expires_at", "repository_id", "ref", "protected_ref", "job_workflow_ref",
	"job_workflow_sha", "workflow_ref", "event_name", "environment", "runner_environment",
}

func matcherIndex(m string) int {
	for i, v := range matcherOrder {
		if v == m {
			return i
		}
	}
	return -1
}

// Evaluate returns the first rule, in file order, whose claims matchers match and whose
// permissions cover the request. Repository targets are resolved by the caller.
func (b *Bundle) Evaluate(c core.Claims, req core.TokenRequest, now time.Time) (*Rule, *core.BrokerError) {
	if !isRole(req.Role) {
		return nil, core.Deny(400, core.ReasonUnknownRole)
	}
	p, ok := b.Policies[req.Role]
	if inBrokerRoles[req.Role] || !ok {
		denial := core.Deny(403, core.ReasonNoMatchingRule)
		denial.Matcher = "role"
		return nil, denial
	}
	best, bestIdx := "", -1
	for i := range p.Rules {
		r := &p.Rules[i]
		ok, failed := r.MatchClaims(c, req.Role, b.Owner.TrustedWorkflowRepositories, now)
		if !ok {
			if idx := matcherIndex(failed); idx > bestIdx {
				best, bestIdx = failed, idx
			}
			continue
		}
		if !permissionsWithin(req.Permissions, r.Permissions) {
			return nil, core.Deny(403, core.ReasonScopeExceedsPolicy)
		}
		return r, nil
	}
	denial := core.Deny(403, core.ReasonNoMatchingRule)
	denial.Matcher = best
	return nil, denial
}

// permissionsWithin reports whether every requested permission is in the ceiling at an
// equal or lower level. An unknown name or level is outside it.
func permissionsWithin(req, ceiling core.Permissions) bool {
	for name, lvl := range req {
		want, ok := ceiling[name]
		if !ok || permLevel[lvl] == 0 || permLevel[lvl] > permLevel[want] {
			return false
		}
	}
	return true
}
