package memory_test

import (
	"testing"

	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/secrets/memory"
)

func TestSecretsContract(t *testing.T) {
	contracttest.RunSecretStore(t, func(t *testing.T) core.SecretStore { return memory.NewSecrets() })
}
