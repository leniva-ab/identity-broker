package contracttest

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// RunAuditLog checks an AuditLog adapter. newAudit returns the adapter and a
// function that reads back every record it accepted, in write order.
func RunAuditLog(t *testing.T, newAudit func(t *testing.T) (core.AuditLog, func() []core.AuditRecord)) {
	t.Helper()
	ctx := context.Background()

	t.Run("accepted record is readable", func(t *testing.T) {
		a, read := newAudit(t)
		rec := core.AuditRecord{
			ID: "a1", Time: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Kind: "token",
			Decision: "allow", Role: "release", OwnerID: 9, TokenSHA256: "abc",
			Claims:        map[string]any{"repository": "o/r"},
			RepositoryIDs: []int64{1, 2},
			Permissions:   core.Permissions{"contents": "read"},
			Detail:        map[string]any{"k": "v"},
		}
		if err := a.Write(ctx, rec); err != nil {
			t.Fatal(err)
		}
		got := read()
		if len(got) != 1 || !reflect.DeepEqual(got[0], rec) {
			t.Fatalf("got %+v, want [%+v]", got, rec)
		}
	})

	t.Run("records keep write order", func(t *testing.T) {
		a, read := newAudit(t)
		for _, id := range []string{"1", "2", "3"} {
			if err := a.Write(ctx, core.AuditRecord{ID: id, Kind: "deny"}); err != nil {
				t.Fatal(err)
			}
		}
		got := read()
		if len(got) != 3 || got[0].ID != "1" || got[1].ID != "2" || got[2].ID != "3" {
			t.Fatalf("order: %+v", got)
		}
	})

	t.Run("later mutation of input does not change stored record", func(t *testing.T) {
		a, read := newAudit(t)
		rec := core.AuditRecord{ID: "m", RepositoryIDs: []int64{1}, Claims: map[string]any{"a": 1}}
		if err := a.Write(ctx, rec); err != nil {
			t.Fatal(err)
		}
		rec.RepositoryIDs[0] = 99
		rec.Claims["a"] = 2
		got := read()[0]
		if got.RepositoryIDs[0] != 1 || got.Claims["a"] != 1 {
			t.Fatalf("stored record aliased the caller's data: %+v", got)
		}
	})

	t.Run("reader result is a copy", func(t *testing.T) {
		a, read := newAudit(t)
		if err := a.Write(ctx, core.AuditRecord{ID: "r", RepositoryIDs: []int64{1}, Detail: map[string]any{"a": 1}, Permissions: core.Permissions{"x": "read"}}); err != nil {
			t.Fatal(err)
		}
		first := read()
		first[0].ID = "mutated"
		first[0].RepositoryIDs[0] = 99
		first[0].Detail["a"] = 2
		first[0].Permissions["x"] = "write"
		got := read()[0]
		if got.ID != "r" || got.RepositoryIDs[0] != 1 || got.Detail["a"] != 1 || got.Permissions["x"] != "read" {
			t.Fatalf("stored record changed through the reader: %+v", got)
		}
	})
}
