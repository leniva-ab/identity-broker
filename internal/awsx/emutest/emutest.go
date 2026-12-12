//go:build emulator

// Package emutest builds SDK configs for tests against the local AWS emulator and refuses
// to run unless the environment cannot reach a real AWS account.
package emutest

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/leniva-ab/identity-broker/internal/awsx"
)

// Region is the only region the emulator serves.
const Region = "us-east-1"

// Endpoint is the emulator URL from IBROKER_TEST_AWS_ENDPOINT, checked to be loopback.
func Endpoint(t testing.TB) string {
	t.Helper()
	ep := os.Getenv("IBROKER_TEST_AWS_ENDPOINT")
	if ep == "" {
		t.Fatal("IBROKER_TEST_AWS_ENDPOINT is not set; run through make test-emulators-aws")
	}
	u, err := url.Parse(ep)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		t.Fatalf("endpoint %q is not the loopback emulator", ep)
	}
	for _, kv := range os.Environ() {
		if k, v, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "AWS_ENDPOINT_URL") && v != "" {
			t.Fatalf("%s must be unset in emulator tests", k)
		}
	}
	for k, want := range map[string]string{"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null"} {
		if os.Getenv(k) != want {
			t.Fatalf("%s must be %s in emulator tests", k, want)
		}
	}
	if os.Getenv("AWS_PROFILE") != "" {
		t.Fatal("AWS_PROFILE must be unset in emulator tests")
	}
	return ep
}

// Config is an SDK config with the explicit emulator endpoint and random dummy credentials.
func Config(t testing.TB) aws.Config {
	t.Helper()
	cfg, err := awsx.NewConfig(context.Background(), Region, Endpoint(t))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
