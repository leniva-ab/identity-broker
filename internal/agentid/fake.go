package agentid

import (
	"context"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
)

type fake struct{ v core.IdentityVerifier }

// NewFake is for local and e2e runs: the verified token's sub is the service account email or role ARN.
func NewFake(v core.IdentityVerifier) Verifier { return fake{v: v} }

func (f fake) Verify(ctx context.Context, raw string) (Principal, error) {
	c, err := f.v.Verify(ctx, raw)
	if err != nil {
		return Principal{}, err
	}
	switch {
	case c.Subject == "":
		return Principal{}, invalid("token has no sub")
	case strings.Contains(c.Subject, "@"):
		return Principal{GCPServiceAccount: c.Subject}, nil
	}
	return Principal{AWSRoleARN: c.Subject}, nil
}
