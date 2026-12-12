package app

import (
	"context"
	"errors"
	"fmt"
	"os"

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

// emulatorEnv are the variables that make the Google SDKs talk to a local emulator without credentials.
var emulatorEnv = []string{"FIRESTORE_EMULATOR_HOST", "PUBSUB_EMULATOR_HOST", "STORAGE_EMULATOR_HOST", "SPANNER_EMULATOR_HOST", "BIGTABLE_EMULATOR_HOST", "DATASTORE_EMULATOR_HOST"}

// checkNoEmulator stops a production start that inherited an emulator endpoint.
func checkNoEmulator() error {
	if os.Getenv("IBROKER_ALLOW_EMULATOR") == "1" {
		return nil
	}
	for _, v := range emulatorEnv {
		if os.Getenv(v) != "" {
			return fmt.Errorf("%s is set; refusing to use an emulator on gcp (set IBROKER_ALLOW_EMULATOR=1 to allow)", v)
		}
	}
	return nil
}

func buildGCP(ctx context.Context, g config.GCPConfig) (Adapters, error) {
	if err := checkNoEmulator(); err != nil {
		return Adapters{}, err
	}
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
