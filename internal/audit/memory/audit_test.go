package memory_test

import (
	"context"
	"errors"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestAuditContract(t *testing.T) {
	contracttest.RunAuditLog(t, func(t *testing.T) (core.AuditLog, func() []core.AuditRecord) {
		a := memory.NewAudit()
		return a, a.Records
	})
}

func TestFailWith(t *testing.T) {
	ctx := context.Background()
	a := memory.NewAudit()
	boom := errors.New("boom")
	a.FailWith(boom)
	if err := a.Write(ctx, core.AuditRecord{ID: "x"}); !errors.Is(err, boom) {
		t.Fatalf("err=%v, want boom", err)
	}
	if n := len(a.Records()); n != 0 {
		t.Fatalf("failed write stored %d records", n)
	}
	a.FailWith(nil)
	if err := a.Write(ctx, core.AuditRecord{ID: "y"}); err != nil {
		t.Fatal(err)
	}
	if n := len(a.Records()); n != 1 {
		t.Fatalf("records=%d, want 1", n)
	}
}
