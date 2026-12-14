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

// BuildAgent returns the router of an onboarding agent (mode onboarding-agent). It holds no
// bundle, state store or audit log: only the owner's custody and secret store, a GitHub client
// that needs no credential, and the cloud identity it proves to the broker.
func BuildAgent(ctx context.Context, cfg *config.Config, scm agent.SCM, stderr io.Writer) (http.Handler, error) {
	a := cfg.Agent
	d := agent.Deps{
		Config: agent.Config{OwnerID: a.OwnerID, BrokerURL: a.BrokerURL},
		HTTP:   HTTPClient(DefaultHTTPTimeout), SCM: scm, Logger: oplog.New(stderr),
	}
	switch cfg.Cloud {
	case "gcp":
		if err := checkNoEmulator(); err != nil {
			return nil, err
		}
		kc, err := custodykms.New(ctx, cfg.GCP.KeyRing)
		if err != nil {
			return nil, err
		}
		sm, err := secretsgcp.New(ctx, cfg.GCP.Project)
		if err != nil {
			return nil, err
		}
		d.Custody, d.Secrets = kc, sm
		d.Config.Location = agent.Location{GCPKeyRing: cfg.GCP.KeyRing}
		d.Token = agent.GCPTokenSource(nil, "", a.BrokerURL)
	case "aws":
		if err := checkAWSEndpoint(cfg.AWS); err != nil {
			return nil, err
		}
		sdk, err := awsx.NewConfig(ctx, cfg.AWS.Region, cfg.AWS.Endpoint)
		if err != nil {
			return nil, err
		}
		d.Custody, d.Secrets = custodyaws.New(sdk), secretsaws.New(sdk).WithAccount(a.AWSAccount)
		d.Config.Location = agent.Location{AWSRegion: cfg.AWS.Region, AWSAccount: a.AWSAccount}
		d.Token = agent.AWSTokenSource(sdk, a.BrokerURL)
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
