//go:build emulator

package firestore_test

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	fsstore "github.com/leniva-ab/identity-broker/internal/store/firestore"
)

var runID atomic.Int64

// newStore gives each case its own collection prefix, so cases never see each other's documents.
func newStore(t *testing.T, now func() time.Time) *fsstore.Store {
	t.Helper()
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Fatal("FIRESTORE_EMULATOR_HOST is not set")
	}
	prefix := fmt.Sprintf("t%d_%d_", time.Now().UnixNano(), runID.Add(1))
	s, err := fsstore.New(context.Background(), "emulator-project", prefix, fsstore.WithClock(now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreContract_Emulator(t *testing.T) {
	contracttest.RunStateStore(t, func(t *testing.T) (core.StateStore, *contracttest.Clock) {
		clk := contracttest.NewClock()
		return newStore(t, clk.Now), clk
	})
}

func TestStoreContract_EmulatorRealClock(t *testing.T) {
	contracttest.RunStateStore(t, func(t *testing.T) (core.StateStore, *contracttest.Clock) {
		return newStore(t, nil), nil
	})
}

func TestReserveRejectsBadKind_Emulator(t *testing.T) {
	s := newStore(t, nil)
	for _, kind := range []string{"", "a/b"} {
		if _, err := s.Reserve(context.Background(), kind, "k", time.Now().Add(time.Hour)); err == nil {
			t.Fatalf("kind %q must be rejected", kind)
		}
	}
}
