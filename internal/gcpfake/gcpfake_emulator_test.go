//go:build emulator

package gcpfake_test

import (
	"context"
	"os"
	"testing"

	"cloud.google.com/go/firestore"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/gcpfake"
)

func client(t *testing.T) *firestore.Client {
	t.Helper()
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Fatal("FIRESTORE_EMULATOR_HOST is not set; run through make test-emulators-gcp")
	}
	c, err := firestore.NewClient(context.Background(), "ibroker-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestCustodyContract_Emulator(t *testing.T) {
	contracttest.RunKeyCustody(t, func(t *testing.T) (core.KeyCustody, func(string)) {
		c := gcpfake.NewCustody(client(t))
		return c, c.Create
	})
}

func TestSecretsContract_Emulator(t *testing.T) {
	contracttest.RunSecretStore(t, func(t *testing.T) core.SecretStore { return gcpfake.NewSecrets(client(t)) })
}
