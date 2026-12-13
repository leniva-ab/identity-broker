package oplog_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
)

func TestClassHasNoErrorText(t *testing.T) {
	leak := "token-ghs_abc"
	err := fmt.Errorf("kms: %w", fmt.Errorf("%w: %s", core.ErrUnavailable, leak))
	got := oplog.Class(err)
	if strings.Contains(got, leak) || !strings.Contains(got, "unavailable") {
		t.Fatalf("class %q", got)
	}
	if got := oplog.Class(fmt.Errorf("x: %w", core.ErrNotFound)); !strings.Contains(got, "not_found") {
		t.Fatalf("class %q", got)
	}
	if oplog.Class(nil) != "" {
		t.Fatal("nil class")
	}
}

func TestDenyLine(t *testing.T) {
	var buf bytes.Buffer
	be := core.Deny(503, core.ReasonKMSUnavailable).WithErr(errors.New("secret text"))
	be.Matcher = "m"
	oplog.Deny(oplog.New(&buf), "aud-1", be, "release", 42)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if line["audit_id"] != "aud-1" || line["reason"] != "KMS_UNAVAILABLE" || line["matcher"] != "m" || line["role"] != "release" || line["owner_id"] != float64(42) {
		t.Fatalf("line %v", line)
	}
	if strings.Contains(buf.String(), "secret text") {
		t.Fatalf("error text logged: %s", buf.String())
	}
}

func TestNilLoggerIsSafe(t *testing.T) {
	oplog.Deny(nil, "a", core.Deny(400, core.ReasonBadRequest), "", 0)
	oplog.Failure(nil, "x", "a", errors.New("e"))
}
