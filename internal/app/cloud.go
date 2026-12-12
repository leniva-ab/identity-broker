package app

import (
	"context"
	"errors"
	"fmt"

	auditgcp "github.com/leniva-ab/identity-broker/internal/audit/gcp"
	auditmem "github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	custodyfake "github.com/leniva-ab/identity-broker/internal/custody/fake"
	custodykms "github.com/leniva-ab/identity-broker/internal/custody/gcpkms"
	secretsgcp "github.com/leniva-ab/identity-broker/internal/secrets/gcpsm"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	storefs "github.com/leniva-ab/identity-broker/internal/store/firestore"
	storemem "github.com/leniva-ab/identity-broker/internal/store/memory"
)

// CloudAdapters builds the custody, state, audit and secret ports of cfg.Cloud. The caller adds
// the identity verifier and the SCM client. Slots is set only where the process creates empty
// key slots itself; on GCP the operator's infrastructure code owns them.
func CloudAdapters(ctx context.Context, cfg *config.Config) (Adapters, error) {
	switch cfg.Cloud {
	case "local":
		c := custodyfake.New()
		return Adapters{Custody: c, Store: storemem.NewStore(), Audit: auditmem.NewAudit(),
			Secrets: secretsmem.NewSecrets(), Slots: c}, nil
	case "gcp":
		return buildGCP(ctx, cfg.GCP)
	}
	return Adapters{}, fmt.Errorf("cloud %q: cloud adapter not built yet", cfg.Cloud)
}

func buildGCP(ctx context.Context, g config.GCPConfig) (Adapters, error) {
	if g.Project == "" {
		return Adapters{}, errors.New("gcp.project is required when cloud is gcp")
	}
	if g.KeyRing == "" {
		return Adapters{}, errors.New("gcp.key_ring is required when cloud is gcp")
	}
	logName := g.LogName
	if logName == "" {
		logName = "ibroker-audit"
	}
	kc, err := custodykms.New(ctx, g.KeyRing)
	if err != nil {
		return Adapters{}, err
	}
	st, err := storefs.New(ctx, g.Project, g.FirestorePrefix)
	if err != nil {
		return Adapters{}, err
	}
	au, err := auditgcp.New(ctx, g.Project, logName)
	if err != nil {
		return Adapters{}, err
	}
	sm, err := secretsgcp.New(ctx, g.Project)
	if err != nil {
		return Adapters{}, err
	}
	return Adapters{Custody: kc, Store: st, Audit: au, Secrets: sm}, nil
}
