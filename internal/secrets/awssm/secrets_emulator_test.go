//go:build emulator

package awssm_test

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/awsx/emutest"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/secrets/awssm"
)

func TestSecretsContract_Emulator(t *testing.T) {
	contracttest.RunSecretStore(t, func(t *testing.T) core.SecretStore {
		return awssm.New(emutest.Config(t))
	})
}

var n atomic.Int64

func TestNameValidationAndVersions_Emulator(t *testing.T) {
	s := awssm.New(emutest.Config(t))
	for _, bad := range []string{"", "a/b", "a b"} {
		if err := s.Put(t.Context(), bad, []byte("x")); err == nil {
			t.Errorf("name %q must be rejected", bad)
		}
	}
	name := fmt.Sprintf("v-%d-%d", time.Now().UnixNano(), n.Add(1))
	for _, v := range []string{"one", "two"} {
		if err := s.Put(t.Context(), name, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := s.Get(t.Context(), name); err != nil || string(got) != "two" {
		t.Fatalf("get=%q err=%v, want the latest version", got, err)
	}
}
