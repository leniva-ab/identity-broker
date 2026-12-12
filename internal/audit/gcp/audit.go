// Package gcp is a core.AuditLog on Cloud Logging.
package gcp

import (
	"context"
	"encoding/json"
	"fmt"

	"cloud.google.com/go/logging"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/gcpx"
)

// Audit implements core.AuditLog; each record is one synchronous entry with the record as jsonPayload.
type Audit struct {
	client *logging.Client
	logger *logging.Logger
}

var _ core.AuditLog = (*Audit)(nil)

// New creates an Audit for projectID writing to logName.
func New(ctx context.Context, projectID, logName string) (*Audit, error) {
	c, err := logging.NewClient(ctx, "projects/"+projectID)
	if err != nil {
		return nil, fmt.Errorf("logging client: %w", err)
	}
	return NewWithClient(c, logName), nil
}

// NewWithClient wraps a client; Close closes it.
func NewWithClient(c *logging.Client, logName string, opts ...logging.LoggerOption) *Audit {
	return &Audit{client: c, logger: c.Logger(logName, opts...)}
}

// Close flushes and releases the client.
func (a *Audit) Close() error { return a.client.Close() }

func (a *Audit) Write(ctx context.Context, r core.AuditRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit encode: %w", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("audit encode: %w", err)
	}
	e := logging.Entry{Payload: payload, Timestamp: r.Time}
	return gcpx.Wrap("cloud logging write", a.logger.LogSync(ctx, e))
}
