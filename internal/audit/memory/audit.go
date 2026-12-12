// Package memory is an in-process AuditLog for tests and local runs.
package memory

import (
	"context"
	"maps"
	"slices"
	"sync"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Audit implements core.AuditLog.
type Audit struct {
	mu   sync.Mutex
	recs []core.AuditRecord
	err  error
}

var _ core.AuditLog = (*Audit)(nil)

// NewAudit returns an empty log.
func NewAudit() *Audit { return &Audit{} }

// FailWith makes later writes return err; nil restores normal writes.
func (a *Audit) FailWith(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.err = err
}

func (a *Audit) Write(_ context.Context, r core.AuditRecord) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.recs = append(a.recs, cloneRecord(r))
	return nil
}

// Records returns a deep copy of every accepted record in write order.
func (a *Audit) Records() []core.AuditRecord {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]core.AuditRecord, len(a.recs))
	for i, r := range a.recs {
		out[i] = cloneRecord(r)
	}
	return out
}

func cloneRecord(r core.AuditRecord) core.AuditRecord {
	r.Claims = cloneMap(r.Claims)
	r.Detail = cloneMap(r.Detail)
	r.RepositoryIDs = slices.Clone(r.RepositoryIDs)
	r.Permissions = maps.Clone(r.Permissions)
	return r
}

func cloneMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneValue(v)
	}
	return out
}

func cloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return cloneMap(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = cloneValue(e)
		}
		return out
	case []string:
		return slices.Clone(x)
	case []int64:
		return slices.Clone(x)
	default:
		return v
	}
}
