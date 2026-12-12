package aws

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs"
	"github.com/leniva-ab/identity-broker/internal/core"
)

func newAudit(t *testing.T, status int, typ, body string, got *[]byte) *Audit {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got != nil {
			*got, _ = io.ReadAll(r.Body)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if typ != "" {
			w.Header().Set("X-Amzn-ErrorType", typ)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := cloudwatchlogs.NewFromConfig(aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("dummy-id", "dummy-secret", ""),
	})
	a := NewWithClient(c, "grp", "strm")
	a.now = func() time.Time { return time.UnixMilli(1700000000123) }
	return a
}

func TestWriteSendsRecordJSON(t *testing.T) {
	var body []byte
	a := newAudit(t, 200, "", `{}`, &body)
	rec := core.AuditRecord{ID: "a1", Kind: "token", Time: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := a.Write(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	var req struct {
		LogGroupName, LogStreamName string
		LogEvents                   []struct {
			Message   string
			Timestamp int64
		}
	}
	if err := json.Unmarshal(body, &req); err != nil {
		t.Fatal(err)
	}
	if req.LogGroupName != "grp" || req.LogStreamName != "strm" || len(req.LogEvents) != 1 || req.LogEvents[0].Timestamp != 1700000000123 {
		t.Fatalf("request: %s", body)
	}
	var got core.AuditRecord
	if err := json.Unmarshal([]byte(req.LogEvents[0].Message), &got); err != nil || got.ID != "a1" || !got.Time.Equal(rec.Time) {
		t.Fatalf("message: %s (%v)", req.LogEvents[0].Message, err)
	}
}

func TestWriteErrorsAreReturned(t *testing.T) {
	a := newAudit(t, 400, "ThrottlingException", `{"__type":"ThrottlingException"}`, nil)
	if err := a.Write(context.Background(), core.AuditRecord{ID: "x"}); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err=%v, want ErrUnavailable", err)
	}
	a = newAudit(t, 400, "ResourceNotFoundException", `{"__type":"ResourceNotFoundException"}`, nil)
	if err := a.Write(context.Background(), core.AuditRecord{ID: "x"}); err == nil || errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err=%v, want a permanent error", err)
	}
}

func TestRejectedEventIsAnError(t *testing.T) {
	a := newAudit(t, 200, "", `{"rejectedLogEventsInfo":{"tooOldLogEventEndIndex":1}}`, nil)
	if err := a.Write(context.Background(), core.AuditRecord{ID: "x"}); err == nil {
		t.Fatal("a rejected event must be an error")
	}
}
