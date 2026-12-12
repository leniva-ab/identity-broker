package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
)

func TestBuildAWSWithEmulatorEndpoint(t *testing.T) {
	// No shared AWS file may be read, and no ambient endpoint or CA may be in play.
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_CA_BUNDLE", "")
	a := config.AWSConfig{Region: "us-east-1", Table: "t", LogGroup: "g", Endpoint: "https://127.0.0.1:1"}
	if _, err := buildAWS(context.Background(), a); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("endpoint without opt-in: %v", err)
	}
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	ad, err := buildAWS(context.Background(), a)
	if err != nil || ad.Custody == nil || ad.Store == nil || ad.Audit == nil || ad.Secrets == nil {
		t.Fatalf("with opt-in: %+v %v", ad, err)
	}
}

// TestBuildAWSEmulatorIgnoresSharedFiles: a profile with an endpoint and region must not leak
// into an emulator client.
func TestBuildAWSEmulatorIgnoresSharedFiles(t *testing.T) {
	f := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(f, []byte("[default]\nregion = eu-west-1\nendpoint_url = https://example.invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", f)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_ENDPOINT_URL", "")
	t.Setenv("AWS_CA_BUNDLE", "")
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	a := config.AWSConfig{Region: "us-east-1", Table: "t", LogGroup: "g", Endpoint: "https://127.0.0.1:1"}
	if _, err := buildAWS(context.Background(), a); err != nil {
		t.Fatal(err)
	}
}

func TestGCPTestOnlyFakesNeedEmulatorOptIn(t *testing.T) {
	t.Setenv("IBROKER_TEST_ONLY_GCP_FAKES", "1")
	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:1")
	g := config.GCPConfig{Project: "p"}
	t.Setenv("IBROKER_ALLOW_EMULATOR", "")
	if _, err := buildGCP(context.Background(), g); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("fakes without opt-in: %v", err)
	}
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	t.Setenv("FIRESTORE_EMULATOR_HOST", "")
	if _, err := buildGCP(context.Background(), g); err == nil || !strings.Contains(err.Error(), "FIRESTORE_EMULATOR_HOST") {
		t.Fatalf("fakes without emulator host: %v", err)
	}
	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:1")
	ad, err := buildGCP(context.Background(), g)
	if err != nil || ad.Custody == nil || ad.Store == nil || ad.Audit == nil || ad.Secrets == nil {
		t.Fatalf("with opt-in: %+v %v", ad, err)
	}
}
