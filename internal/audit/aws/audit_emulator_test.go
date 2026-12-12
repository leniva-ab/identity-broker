//go:build emulator

package aws_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	auditaws "github.com/leniva-ab/identity-broker/internal/audit/aws"
	"github.com/leniva-ab/identity-broker/internal/awsx/emutest"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
)

func setup(t *testing.T) (*cloudwatchlogs.Client, string, string) {
	t.Helper()
	c := cloudwatchlogs.NewFromConfig(emutest.Config(t))
	suffix := time.Now().UnixNano()
	group, stream := fmt.Sprintf("/ibroker/test-%d", suffix), "audit"
	if _, err := c.CreateLogGroup(t.Context(), &cloudwatchlogs.CreateLogGroupInput{LogGroupName: &group}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CreateLogStream(t.Context(), &cloudwatchlogs.CreateLogStreamInput{LogGroupName: &group, LogStreamName: &stream}); err != nil {
		t.Fatal(err)
	}
	return c, group, stream
}

func TestWriteAndReadBack_Emulator(t *testing.T) {
	c, group, stream := setup(t)
	a := auditaws.New(emutest.Config(t), group, stream)
	rec := core.AuditRecord{
		ID: "a1", Time: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Kind: "token", Decision: "allow",
		Role: "release", OwnerID: 9, TokenSHA256: "abc", RepositoryIDs: []int64{1, 2},
		Permissions: core.Permissions{"contents": "read"},
	}
	for _, id := range []string{"1", "2", "3"} {
		if err := a.Write(context.Background(), core.AuditRecord{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Write(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	out, err := c.GetLogEvents(t.Context(), &cloudwatchlogs.GetLogEventsInput{
		LogGroupName: &group, LogStreamName: &stream, StartFromHead: aws.Bool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Events) != 4 {
		t.Fatalf("events=%d, want 4", len(out.Events))
	}
	for i, id := range []string{"1", "2", "3"} {
		var got core.AuditRecord
		if err := json.Unmarshal([]byte(*out.Events[i].Message), &got); err != nil || got.ID != id {
			t.Fatalf("event %d: %v %+v", i, err, got)
		}
	}
	var got core.AuditRecord
	if err := json.Unmarshal([]byte(*out.Events[3].Message), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "a1" || got.OwnerID != 9 || got.TokenSHA256 != "abc" || len(got.RepositoryIDs) != 2 ||
		got.Permissions["contents"] != "read" || !got.Time.Equal(rec.Time) {
		t.Fatalf("payload: %s", *out.Events[3].Message)
	}
}

func TestWriteErrorIsReturned_Emulator(t *testing.T) {
	_, group, _ := setup(t)
	a := auditaws.New(emutest.Config(t), group, "no-such-stream")
	if err := a.Write(context.Background(), core.AuditRecord{ID: "x"}); err == nil {
		t.Fatal("writing to a missing stream must fail, not be dropped")
	}
}

// TestAuditContract_Emulator runs the shared suite, so Claims and Detail round trip too.
func TestAuditContract_Emulator(t *testing.T) {
	contracttest.RunAuditLog(t, func(t *testing.T) (core.AuditLog, func() []core.AuditRecord) {
		c, group, stream := setup(t)
		read := func() []core.AuditRecord {
			out, err := c.GetLogEvents(t.Context(), &cloudwatchlogs.GetLogEventsInput{
				LogGroupName: &group, LogStreamName: &stream, StartFromHead: aws.Bool(true),
			})
			if err != nil {
				t.Fatal(err)
			}
			var recs []core.AuditRecord
			for _, e := range out.Events {
				r, err := contracttest.DecodeAuditRecord([]byte(*e.Message))
				if err != nil {
					t.Fatal(err)
				}
				recs = append(recs, r)
			}
			return recs
		}
		return auditaws.New(emutest.Config(t), group, stream), read
	})
}
