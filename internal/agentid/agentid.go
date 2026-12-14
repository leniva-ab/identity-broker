// Package agentid verifies the cloud identity of an owner's onboarding agent.
package agentid

import (
	"context"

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
		return p.AWSRoleARN == a.AWSRoleARN
	}
	return false
}
