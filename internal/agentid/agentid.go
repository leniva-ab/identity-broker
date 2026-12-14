// Package agentid verifies the cloud identity of an owner's onboarding agent.
package agentid

import (
	"context"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

// Principal is a verified agent identity; exactly one field is set.
type Principal struct{ GCPServiceAccount, AWSRoleARN string }

// Verifier turns a cloud-issued proof of identity into a Principal.
type Verifier interface {
	Verify(ctx context.Context, raw string) (Principal, error)
}

// Matches reports whether p is exactly the identity the owner registered.
func (p Principal) Matches(a policy.AgentIdentity) bool {
	switch {
	case p.GCPServiceAccount != "":
		return p.GCPServiceAccount == a.GCPServiceAccount
	case p.AWSRoleARN != "":
		reg, ok := stripRolePath(a.AWSRoleARN)
		return ok && p.AWSRoleARN == reg
	}
	return false
}

// stripRolePath drops the IAM path: STS reports assumed roles without it.
func stripRolePath(arn string) (string, bool) {
	prefix, rest, found := strings.Cut(arn, ":role/")
	if !found || !strings.HasPrefix(prefix, "arn:") {
		return "", false
	}
	name := rest[strings.LastIndex(rest, "/")+1:]
	if name == "" {
		return "", false
	}
	return prefix + ":role/" + name, true
}
