package app

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
)

func TestFakeAgentIdentityGuards(t *testing.T) {
	gcp := &config.Config{Cloud: "gcp"}
	aws := &config.Config{Cloud: "aws", AWS: config.AWSConfig{Endpoint: "https://127.0.0.1:9297"}}
	set := func(id, emu, fakes, fs string) {
		t.Setenv("IBROKER_TEST_ONLY_AGENT_IDENTITY", id)
		t.Setenv("IBROKER_ALLOW_EMULATOR", emu)
		t.Setenv("IBROKER_TEST_ONLY_GCP_FAKES", fakes)
		t.Setenv("FIRESTORE_EMULATOR_HOST", fs)
	}
	refused := func(name string, cfg *config.Config) {
		t.Helper()
		var w bytes.Buffer
		if on, err := FakeAgentIdentity(cfg, &w); err == nil || on || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("%s: %v %v", name, on, err)
		}
	}
	set("1", "", "1", "127.0.0.1:1")
	refused("no emulator opt-in", gcp)
	set("1", "1", "", "")
	refused("gcp without the fakes", gcp)
	set("1", "1", "1", "")
	refused("gcp without a firestore emulator", gcp)
	set("1", "1", "", "")
	refused("aws without an endpoint", &config.Config{Cloud: "aws"})
	refused("cloud local", &config.Config{Cloud: "local"})
	set("yes", "1", "1", "127.0.0.1:1")
	refused("a value other than 1", gcp)

	set("1", "1", "1", "127.0.0.1:1")
	var w bytes.Buffer
	if on, err := FakeAgentIdentity(gcp, &w); err != nil || !on || !strings.Contains(w.String(), "TEST ONLY") {
		t.Fatalf("gcp on: %v %v %q", on, err, w.String())
	}
	set("1", "1", "", "")
	if on, err := FakeAgentIdentity(aws, io.Discard); err != nil || !on {
		t.Fatalf("aws on: %v %v", on, err)
	}
	set("", "", "", "")
	if on, err := FakeAgentIdentity(gcp, io.Discard); err != nil || on {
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
	t.Setenv("IBROKER_TEST_ONLY_GCP_FAKES", "1")
	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:1")
	cfg.Agent.LocalTokenURL = ""
	if _, err := BuildAgent(context.Background(), cfg, nil, io.Discard); err == nil || !strings.Contains(err.Error(), "local_token_url") {
		t.Fatalf("test-only identity without a token url: %v", err)
	}
}
