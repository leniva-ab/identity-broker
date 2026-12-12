package memory_test

import (
	"testing"

	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/store/memory"
)

func TestStoreContract(t *testing.T) {
	contracttest.RunStateStore(t, func(t *testing.T) (core.StateStore, *contracttest.Clock) {
		clk := contracttest.NewClock()
		return memory.NewStoreWithClock(clk.Now), clk
	})
}

func TestNewStoreUsesRealClock(t *testing.T) {
	contracttest.RunStateStore(t, func(t *testing.T) (core.StateStore, *contracttest.Clock) {
		return memory.NewStore(), nil
	})
}
