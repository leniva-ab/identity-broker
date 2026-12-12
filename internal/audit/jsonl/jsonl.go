// Package jsonl is an AuditLog that writes each record as one JSON line to a writer. It backs
// the local cloud, where stderr is the only durable sink.
package jsonl

import (
	"context"
	"encoding/json"
	"io"
	"sync"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Audit implements core.AuditLog.
type Audit struct {
	mu sync.Mutex
	w  io.Writer
}

var _ core.AuditLog = (*Audit)(nil)

// New returns an Audit that writes to w.
func New(w io.Writer) *Audit { return &Audit{w: w} }

// Write is synchronous and reports a failed write, so the caller fails closed.
func (a *Audit) Write(_ context.Context, r core.AuditRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err = a.w.Write(raw)
	return err
}
