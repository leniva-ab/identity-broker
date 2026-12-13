package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"cloud.google.com/go/firestore"
	auditaws "github.com/leniva-ab/identity-broker/internal/audit/aws"
	auditgcp "github.com/leniva-ab/identity-broker/internal/audit/gcp"
	auditjsonl "github.com/leniva-ab/identity-broker/internal/audit/jsonl"
	auditmem "github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/config"
	custodyaws "github.com/leniva-ab/identity-broker/internal/custody/awskms"
	custodyfake "github.com/leniva-ab/identity-broker/internal/custody/fake"
	custodykms "github.com/leniva-ab/identity-broker/internal/custody/gcpkms"
	"github.com/leniva-ab/identity-broker/internal/gcpfake"
	secretsaws "github.com/leniva-ab/identity-broker/internal/secrets/awssm"
	secretsgcp "github.com/leniva-ab/identity-broker/internal/secrets/gcpsm"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	storeddb "github.com/leniva-ab/identity-broker/internal/store/dynamodb"
	storefs "github.com/leniva-ab/identity-broker/internal/store/firestore"
	storemem "github.com/leniva-ab/identity-broker/internal/store/memory"
)

// CloudAdapters builds the custody, state, audit and secret ports of cfg.Cloud; stderr takes the
// local cloud's warning and audit lines. The caller adds
// the identity verifier and the SCM client. Slots is set only where the process creates empty
// key slots itself; on GCP the operator's infrastructure code owns them.
func CloudAdapters(ctx context.Context, cfg *config.Config, stderr io.Writer) (Adapters, error) {
	switch cfg.Cloud {
	case "local":
		if os.Getenv("IBROKER_ALLOW_LOCAL") != "1" {
			return Adapters{}, errors.New("cloud local keeps keys and state in memory; refusing to start (set IBROKER_ALLOW_LOCAL=1 to allow)")
		}
		fmt.Fprintln(stderr, "warning: cloud local: keys, state and secrets live in memory and vanish on exit; audit goes to stderr; not for production")
		c := custodyfake.New()
		return Adapters{Custody: c, Store: storemem.NewStore(), Audit: auditjsonl.New(stderr),
			Secrets: secretsmem.NewSecrets(), Slots: c}, nil
	case "gcp":
		return buildGCP(ctx, cfg.GCP)
	case "aws":
		return buildAWS(ctx, cfg.AWS)
	}
	return Adapters{}, fmt.Errorf("cloud %q: no such adapter", cfg.Cloud)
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

// testOnlyGCPFakes swaps the services without a local emulator (KMS, Secret Manager, Logging)
// for stand-ins on the Firestore emulator; it exists for the compose end-to-end suite.
const testOnlyGCPFakes = "IBROKER_TEST_ONLY_GCP_FAKES"

// buildGCPTestOnly keeps keys and secrets in plain Firestore documents and audit in memory, so
// it refuses to run without the emulator opt-in and a Firestore emulator host.
func buildGCPTestOnly(ctx context.Context, g config.GCPConfig) (Adapters, error) {
	if os.Getenv("IBROKER_ALLOW_EMULATOR") != "1" {
		return Adapters{}, fmt.Errorf("%s is set; refusing to use test-only fakes (set IBROKER_ALLOW_EMULATOR=1 to allow)", testOnlyGCPFakes)
	}
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		return Adapters{}, fmt.Errorf("%s needs FIRESTORE_EMULATOR_HOST", testOnlyGCPFakes)
	}
	st, err := storefs.New(ctx, g.Project, g.FirestorePrefix)
	if err != nil {
		return Adapters{}, err
	}
	fc, err := firestore.NewClient(ctx, g.Project)
	if err != nil {
		return Adapters{}, fmt.Errorf("firestore client: %w", err)
	}
	c := gcpfake.NewCustody(fc)
	return Adapters{Custody: c, Store: st, Audit: auditmem.NewAudit(), Secrets: gcpfake.NewSecrets(fc), Slots: c}, nil
}

func buildGCP(ctx context.Context, g config.GCPConfig) (Adapters, error) {
	if err := checkNoEmulator(); err != nil {
		return Adapters{}, err
	}
	if g.Project == "" {
		return Adapters{}, errors.New("gcp.project is required when cloud is gcp")
	}
	switch os.Getenv(testOnlyGCPFakes) {
	case "":
	case "1":
		return buildGCPTestOnly(ctx, g)
	default:
		return Adapters{}, fmt.Errorf("%s must be 1 or unset; refusing to start", testOnlyGCPFakes)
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

// checkAWSEndpoint keeps a production start away from emulators and keeps an emulator start
// away from real AWS. Endpoint env vars are refused in every mode: an emulator is selected only
// by aws.endpoint (with the opt-in), so no service can silently fall back to the default
// credential chain.
func checkAWSEndpoint(a config.AWSConfig) error {
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "AWS_ENDPOINT_URL") && v != "" {
			return fmt.Errorf("%s is set; refusing to start: set aws.endpoint in the config instead", k)
		}
	}
	if os.Getenv("IBROKER_ALLOW_EMULATOR") == "1" {
		if a.Endpoint == "" {
			return errors.New("IBROKER_ALLOW_EMULATOR=1 needs aws.endpoint; refusing to use the default AWS credential chain")
		}
		return nil
	}
	if a.Endpoint != "" {
		return errors.New("aws.endpoint is set; refusing to use an emulator on aws (set IBROKER_ALLOW_EMULATOR=1 to allow)")
	}
	if os.Getenv("AWS_CA_BUNDLE") != "" {
		return errors.New("AWS_CA_BUNDLE is set; refusing to use an emulator CA on aws (set IBROKER_ALLOW_EMULATOR=1 to allow)")
	}
	return nil
}

func buildAWS(ctx context.Context, a config.AWSConfig) (Adapters, error) {
	if err := checkAWSEndpoint(a); err != nil {
		return Adapters{}, err
	}
	for _, f := range []struct{ name, v string }{{"aws.region", a.Region}, {"aws.table", a.Table}, {"aws.log_group", a.LogGroup}} {
		if f.v == "" {
			return Adapters{}, fmt.Errorf("%s is required when cloud is aws", f.name)
		}
	}
	stream := a.LogStream
	if stream == "" {
		stream = "ibroker-audit"
	}
	sdk, err := awsx.NewConfig(ctx, a.Region, a.Endpoint)
	if err != nil {
		return Adapters{}, err
	}
	return Adapters{
		Custody: custodyaws.New(sdk), Store: storeddb.New(sdk, a.Table),
		Audit: auditaws.New(sdk, a.LogGroup, stream), Secrets: secretsaws.New(sdk),
	}, nil
}
