package agentid

import (
	"context"
	"fmt"

	"google.golang.org/api/idtoken"

	"github.com/leniva-ab/identity-broker/internal/core"
)

type validateFunc func(ctx context.Context, token, audience string) (*idtoken.Payload, error)

type gcp struct {
	audience string
	validate validateFunc
}

// NewGCP verifies a Google-signed ID token whose audience is the broker URL.
func NewGCP(audience string) Verifier { return newGCP(audience, idtoken.Validate) }

func newGCP(audience string, validate validateFunc) Verifier {
	return gcp{audience: audience, validate: validate}
}

func invalid(format string, a ...any) error {
	return core.Deny(401, core.ReasonOIDCInvalid).WithErr(fmt.Errorf(format, a...))
}

func (g gcp) Verify(ctx context.Context, raw string) (Principal, error) {
	p, err := g.validate(ctx, raw, g.audience)
	if err != nil {
		return Principal{}, invalid("gcp id token: %v", err)
	}
	if p.Issuer != "https://accounts.google.com" && p.Issuer != "accounts.google.com" {
		return Principal{}, invalid("gcp id token: unexpected issuer")
	}
	if verified, ok := p.Claims["email_verified"].(bool); !ok || !verified {
		return Principal{}, invalid("gcp id token: email not verified")
	}
	email, _ := p.Claims["email"].(string)
	if email == "" {
		return Principal{}, invalid("gcp id token: no email")
	}
	return Principal{GCPServiceAccount: email}, nil
}
