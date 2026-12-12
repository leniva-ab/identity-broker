// Package aws is a core.AuditLog on CloudWatch Logs.
package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs/types"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/core"
)

// Audit implements core.AuditLog: each record is one synchronous PutLogEvents call whose
// message is the record as JSON. The log group and stream are created by the operator.
type Audit struct {
	client        *cloudwatchlogs.Client
	group, stream string
	now           func() time.Time
}

var _ core.AuditLog = (*Audit)(nil)

// New creates an Audit writing to group and stream.
func New(cfg awssdk.Config, group, stream string) *Audit {
	return NewWithClient(cloudwatchlogs.NewFromConfig(cfg), group, stream)
}

// NewWithClient wraps an existing client.
func NewWithClient(c *cloudwatchlogs.Client, group, stream string) *Audit {
	return &Audit{client: c, group: group, stream: stream, now: time.Now}
}

// Write sends r and returns only after CloudWatch accepted it. The event timestamp is the
// write time, because CloudWatch rejects timestamps far from now; the record keeps its own Time.
func (a *Audit) Write(ctx context.Context, r core.AuditRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("audit encode: %w", err)
	}
	out, err := a.client.PutLogEvents(ctx, &cloudwatchlogs.PutLogEventsInput{
		LogGroupName: &a.group, LogStreamName: &a.stream,
		LogEvents: []types.InputLogEvent{{Message: awssdk.String(string(raw)), Timestamp: awssdk.Int64(a.now().UnixMilli())}},
	})
	if err != nil {
		return awsx.Wrap("cloudwatch logs put", err)
	}
	if out.RejectedLogEventsInfo != nil {
		return fmt.Errorf("cloudwatch logs rejected the audit event: %+v", *out.RejectedLogEventsInfo)
	}
	return nil
}
