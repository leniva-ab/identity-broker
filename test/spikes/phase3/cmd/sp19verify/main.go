// Command sp19verify checks an agent cloud identity token the way the broker does (SP-19).
// It reads the token or proof from stdin and prints only the verdict and the principal.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const maxInput = 32 << 10

type verifierFor func(provider, audience string) (agentid.Verifier, error)

func realVerifier(provider, audience string) (agentid.Verifier, error) {
	switch provider {
	case "gcp":
		return agentid.NewGCP(audience), nil
	case "aws":
		return agentid.NewAWS(audience, nil), nil
	}
	return nil, fmt.Errorf("-provider must be gcp or aws")
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, realVerifier))
}

// run exits 0 only when the token is accepted and its principal matches the registered identity.
// It never prints the token, and never the cause text of a rejection (it may carry the token).
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, vf verifierFor) int {
	fs := flag.NewFlagSet("sp19verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "gcp or aws")
	audience := fs.String("audience", "", "the broker URL the token was minted for")
	registered := fs.String("registered", "", "registered service account email (gcp) or role ARN (aws)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *audience == "" || *registered == "" {
		_, _ = fmt.Fprintln(stderr, "sp19verify: -audience and -registered are required")
		return 2
	}
	v, err := vf(*provider, *audience)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sp19verify:", err)
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, maxInput+1))
	if err != nil || len(raw) > maxInput {
		_, _ = fmt.Fprintln(stderr, "sp19verify: stdin unreadable or too large")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := v.Verify(ctx, strings.TrimSpace(string(raw)))
	if err != nil {
		reason := "unknown"
		var be *core.BrokerError
		if errors.As(err, &be) {
			reason = string(be.Reason)
		}
		_, _ = fmt.Fprintf(stdout, "verdict: REJECTED\nreason: %s\n", reason)
		return 1
	}
	id := policy.AgentIdentity{GCPServiceAccount: *registered}
	principal := p.GCPServiceAccount
	if *provider == "aws" {
		id = policy.AgentIdentity{AWSRoleARN: *registered}
		principal = p.AWSRoleARN
	}
	matches := p.Matches(id)
	_, _ = fmt.Fprintf(stdout, "verdict: ACCEPTED\nprincipal: %s\nmatches registered: %t\n", principal, matches)
	if !matches {
		return 1
	}
	return 0
}
