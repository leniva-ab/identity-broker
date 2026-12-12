package app

import (
	"context"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
)

func TestBuildAWSWithEmulatorEndpoint(t *testing.T) {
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
