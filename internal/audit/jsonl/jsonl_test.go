package jsonl_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/audit/jsonl"
	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestWriteEmitsOneJSONLinePerRecord(t *testing.T) {
	var buf bytes.Buffer
	a := jsonl.New(&buf)
	for _, id := range []string{"a", "b"} {
		if err := a.Write(context.Background(), core.AuditRecord{ID: id, Time: time.Unix(1, 0).UTC(), Kind: "deny"}); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines=%d: %q", len(lines), buf.String())
	}
	var got core.AuditRecord
	if err := json.Unmarshal([]byte(lines[1]), &got); err != nil || got.ID != "b" {
		t.Fatalf("line: %v %+v", err, got)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteReportsFailure(t *testing.T) {
	if err := jsonl.New(failWriter{}).Write(context.Background(), core.AuditRecord{ID: "x"}); err == nil {
		t.Fatal("write failure must be an error")
	}
}
