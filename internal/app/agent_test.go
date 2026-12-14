package app

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
)

func TestFakeAgentIdentityNeedsEmulatorOptIn(t *testing.T) {
	t.Setenv("IBROKER_TEST_ONLY_AGENT_IDENTITY", "1")
	t.Setenv("IBROKER_ALLOW_EMULATOR", "")
	if _, err := FakeAgentIdentity(); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("without opt-in: %v", err)
	}
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	if on, err := FakeAgentIdentity(); err != nil || !on {
		t.Fatalf("with opt-in: %v %v", on, err)
	}
	t.Setenv("IBROKER_TEST_ONLY_AGENT_IDENTITY", "yes")
	if _, err := FakeAgentIdentity(); err == nil {
		t.Fatal("a value other than 1 must be refused")
	}
	t.Setenv("IBROKER_TEST_ONLY_AGENT_IDENTITY", "")
	if on, err := FakeAgentIdentity(); err != nil || on {
		t.Fatalf("unset: %v %v", on, err)
	}
}

func TestBuildAgentRefusesLocalTokenOutsideTestOnlyIdentity(t *testing.T) {
	t.Setenv("IBROKER_TEST_ONLY_AGENT_IDENTITY", "")
	cfg := &config.Config{Cloud: "gcp", Mode: "onboarding-agent", Agent: config.AgentConfig{
		OwnerID: 42, BrokerURL: "https://b.example.com", LocalTokenURL: "https://fakes:8444/control/oidc/sign",
	}}
	_, err := BuildAgent(context.Background(), cfg, nil, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "local_token_url") {
		t.Fatalf("local token url on gcp: %v", err)
	}
	t.Setenv("IBROKER_TEST_ONLY_AGENT_IDENTITY", "1")
	t.Setenv("IBROKER_ALLOW_EMULATOR", "1")
	cfg.Agent.LocalTokenURL = ""
	if _, err := BuildAgent(context.Background(), cfg, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "local_token_url") {
		t.Fatalf("test-only identity without a token url: %v", err)
	}
}
