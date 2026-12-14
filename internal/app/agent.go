package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/leniva-ab/identity-broker/internal/agent"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/config"
	custodyaws "github.com/leniva-ab/identity-broker/internal/custody/awskms"
	custodyfake "github.com/leniva-ab/identity-broker/internal/custody/fake"
	custodykms "github.com/leniva-ab/identity-broker/internal/custody/gcpkms"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	secretsaws "github.com/leniva-ab/identity-broker/internal/secrets/awssm"
	secretsgcp "github.com/leniva-ab/identity-broker/internal/secrets/gcpsm"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
)

// testOnlyAgentIdentity swaps the agent's cloud identity for a token of the fake OIDC issuer, which
// the broker then accepts through agentid.NewFake. It exists for the compose end-to-end suite,
// where no cloud proof is available, and also lets the agent use bare key references.
const testOnlyAgentIdentity = "IBROKER_TEST_ONLY_AGENT_IDENTITY"

// FakeAgentIdentity reports whether the test-only agent identity is switched on. It refuses the
// switch unless the process already runs on emulators: gcp needs the test-only GCP fakes on a
// Firestore emulator, aws needs aws.endpoint, and cloud local never needs it. It warns on stderr
// when on, because with it the agent's identity check is only a fake issuer's token.
func FakeAgentIdentity(cfg *config.Config, stderr io.Writer) (bool, error) {
	switch os.Getenv(testOnlyAgentIdentity) {
	case "":
		return false, nil
	case "1":
	default:
		return false, fmt.Errorf("%s must be 1 or unset; refusing to start", testOnlyAgentIdentity)
	}
	refuse := func(why string) (bool, error) {
		return false, fmt.Errorf("%s is set; refusing to use a fake agent identity: %s", testOnlyAgentIdentity, why)
	}
	if os.Getenv("IBROKER_ALLOW_EMULATOR") != "1" {
		return refuse("set IBROKER_ALLOW_EMULATOR=1 to allow")
	}
	switch cfg.Cloud {
	case "gcp":
		if os.Getenv(testOnlyGCPFakes) != "1" || os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
			return refuse(testOnlyGCPFakes + "=1 and FIRESTORE_EMULATOR_HOST are required on gcp")
		}
	case "aws":
		if cfg.AWS.Endpoint == "" {
			return refuse("aws.endpoint is required on aws")
		}
	default:
		return refuse("only gcp and aws use it")
	}
	fmt.Fprintf(stderr, "warning: %s=1: the agent identity is a fake issuer's token. TEST ONLY - not for production\n", testOnlyAgentIdentity)
	return true, nil
}

// BuildAgent returns the router of an onboarding agent (mode onboarding-agent). It holds no
// bundle, state store or audit log: only the owner's custody and secret store, a GitHub client
// that needs no credential, and the cloud identity it proves to the broker.
func BuildAgent(ctx context.Context, cfg *config.Config, scm agent.SCM, stderr io.Writer) (http.Handler, error) {
	a := cfg.Agent
	d := agent.Deps{
		Config: agent.Config{OwnerID: a.OwnerID, BrokerURL: a.BrokerURL},
		HTTP:   HTTPClient(DefaultHTTPTimeout), SCM: scm, Logger: oplog.New(stderr),
	}
	fakeID, err := FakeAgentIdentity(cfg, stderr)
	if err != nil {
		return nil, err
	}
	if cfg.Cloud != "local" {
		if fakeID != (a.LocalTokenURL != "") || (!fakeID && a.LocalClaims != nil) {
			return nil, errors.New("agent.local_token_url and agent.local_claims need cloud local or the test-only agent identity, and that identity needs agent.local_token_url")
		}
		if fakeID {
			d.Token = agent.LocalTokenSource(d.HTTP, a.LocalTokenURL, a.LocalClaims, nil)
		}
	}
	switch cfg.Cloud {
	case "gcp":
		if err := checkNoEmulator(); err != nil {
			return nil, err
		}
		switch os.Getenv(testOnlyGCPFakes) {
		case "":
			kc, err := custodykms.New(ctx, cfg.GCP.KeyRing)
			if err != nil {
				return nil, err
			}
			sm, err := secretsgcp.New(ctx, cfg.GCP.Project)
			if err != nil {
				return nil, err
			}
			d.Custody, d.Secrets = kc, sm
			if !fakeID {
				d.Config.Location = agent.Location{GCPKeyRing: cfg.GCP.KeyRing}
			}
		case "1":
			fk, err := buildGCPTestOnly(ctx, cfg.GCP)
			if err != nil {
				return nil, err
			}
			d.Custody, d.Secrets = fk.Custody, fk.Secrets
		default:
			return nil, fmt.Errorf("%s must be 1 or unset; refusing to start", testOnlyGCPFakes)
		}
		if !fakeID {
			d.Token = agent.GCPTokenSource(nil, "", a.BrokerURL)
		}
	case "aws":
		if err := checkAWSEndpoint(cfg.AWS); err != nil {
			return nil, err
		}
		sdk, err := awsx.NewConfig(ctx, cfg.AWS.Region, cfg.AWS.Endpoint)
		if err != nil {
			return nil, err
		}
		d.Custody, d.Secrets = custodyaws.New(sdk), secretsaws.New(sdk).WithAccount(a.AWSAccount)
		if !fakeID {
			d.Config.Location = agent.Location{AWSRegion: cfg.AWS.Region, AWSAccount: a.AWSAccount}
			d.Token = agent.AWSTokenSource(sdk, a.BrokerURL)
		}
	case "local":
		if os.Getenv("IBROKER_ALLOW_LOCAL") != "1" {
			return nil, errors.New("cloud local keeps keys in memory; refusing to start (set IBROKER_ALLOW_LOCAL=1 to allow)")
		}
		fmt.Fprintln(stderr, "warning: cloud local: the agent keeps keys and secrets in memory and its identity token is a fake; not for production")
		d.Custody, d.Secrets = custodyfake.New(), secretsmem.NewSecrets()
		d.Token = agent.LocalTokenSource(d.HTTP, a.LocalTokenURL, a.LocalClaims, nil)
	default:
		return nil, fmt.Errorf("cloud %q: no such adapter", cfg.Cloud)
	}
	return agent.New(d), nil
}
