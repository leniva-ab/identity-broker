package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// CaseResult is the outcome of one policy case.
type CaseResult struct {
	Role, Name string
	Pass       bool
	Got        string
}

// RunCases runs every case of the bundle in role order and case order.
func (b *Bundle) RunCases(now time.Time) []CaseResult {
	var out []CaseResult
	for _, role := range Roles {
		for _, c := range b.Cases[role] {
			if _, err := claimsFromMap(c.Claims); err != nil {
				out = append(out, CaseResult{Role: role, Name: c.Name, Got: "invalid case: " + err.Error()})
				continue
			}
			got, denial := b.runCase(role, c, now)
			res := CaseResult{Role: role, Name: c.Name, Got: got}
			if denial == nil {
				res.Pass = c.Expect == "allow"
			} else {
				res.Pass = c.Expect == "deny" &&
					(c.Reason == "" || c.Reason == string(denial.Reason)) &&
					(c.Matcher == "" || c.Matcher == denial.Matcher)
			}
			out = append(out, res)
		}
	}
	return out
}

func (b *Bundle) runCase(role string, c Case, now time.Time) (string, *core.BrokerError) {
	denial := b.decide(role, c, now)
	if denial == nil {
		return "allow", nil
	}
	got := "deny " + string(denial.Reason)
	if denial.Matcher != "" {
		got += " " + denial.Matcher
	}
	return got, denial
}

func (b *Bundle) decide(role string, c Case, now time.Time) *core.BrokerError {
	claims, err := claimsFromMap(c.Claims)
	if err != nil {
		return core.Deny(400, core.ReasonBadRequest).WithErr(err)
	}
	if _, ok := c.Claims["repository_owner_id"]; !ok {
		claims.RepositoryOwnerID = b.Owner.OwnerID
	}
	req := c.Request
	req.Role = role

	if inBrokerRoles[role] {
		return b.decideInBroker(role, c, claims, req, now)
	}
	rule, denial := b.Evaluate(claims, req, now)
	if denial != nil {
		return denial
	}
	if rule.Name != c.Rule {
		return noMatch(fmt.Sprintf("rule:%s", rule.Name))
	}
	if !listedWithin(req.Repositories, rule.Targets) {
		return core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	return nil
}

func (b *Bundle) decideInBroker(role string, c Case, claims core.Claims, req core.TokenRequest, now time.Time) *core.BrokerError {
	var rule *Rule
	p := b.Policies[role]
	for i := range p.Rules {
		if p.Rules[i].Name == c.Rule {
			rule = &p.Rules[i]
		}
	}
	if rule == nil {
		return noMatch("rule")
	}
	if role == "deploy-gate" {
		if ok, failed := rule.MatchDeployment(claims.RepositoryID, claims.Ref, claims.Environment, now); !ok {
			return noMatch(failed)
		}
	}
	if !listedWithin(req.Repositories, rule.Targets) {
		if role == "deploy-gate" {
			return core.Deny(403, core.ReasonScopeExceedsPolicy)
		}
		return noMatch("targets")
	}
	if !permissionsWithin(req.Permissions, rule.Permissions) {
		return core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	return nil
}

func noMatch(matcher string) *core.BrokerError {
	d := core.Deny(403, core.ReasonNoMatchingRule)
	d.Matcher = matcher
	return d
}

// listedWithin reports whether every name is in a "listed" target set, ignoring case.
// Other target kinds are resolved against the installation by the caller.
func listedWithin(names []string, t Targets) bool {
	if t.Kind != TargetListed {
		return true
	}
	for _, n := range names {
		found := false
		for _, r := range t.Repositories {
			if strings.EqualFold(r.Name, n) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
