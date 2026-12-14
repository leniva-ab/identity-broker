package core

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestBrokerErrorUnwrap(t *testing.T) {
	err := error(Deny(403, ReasonNoMatchingRule).WithErr(io.EOF))
	if !errors.Is(err, io.EOF) {
		t.Fatal("wrapped error not reachable via errors.Is")
	}
	var be *BrokerError
	if !errors.As(err, &be) || be.Status != 403 || be.Reason != ReasonNoMatchingRule {
		t.Fatalf("errors.As failed: %+v", be)
	}
}

func TestBrokerErrorStringHidesWrapped(t *testing.T) {
	wrapped := errors.New("leak" + "ed-detail")
	e := Deny(502, ReasonKMSUnavailable).WithErr(wrapped)
	if strings.Contains(e.Error(), "leaked") {
		t.Fatalf("Error() leaked wrapped text: %q", e.Error())
	}
	if e.Error() != "KMS_UNAVAILABLE" {
		t.Fatalf("got %q", e.Error())
	}
	e.Matcher = "rule-1"
	if !strings.Contains(e.Error(), "KMS_UNAVAILABLE") || !strings.Contains(e.Error(), "rule-1") {
		t.Fatalf("got %q", e.Error())
	}
}

func TestReasonsComplete(t *testing.T) {
	want := []string{
		"BAD_REQUEST", "UNKNOWN_ROLE", "ROLE_DISABLED", "ONBOARDING_MISMATCH",
		"WEBHOOK_SIGNATURE_INVALID", "OIDC_INVALID", "OIDC_EXPIRED", "OIDC_REPLAY",
		"OWNER_NOT_TRUSTED", "NO_MATCHING_RULE", "SCOPE_EXCEEDS_POLICY", "ALREADY_ONBOARDED",
		"KMS_UNAVAILABLE", "SCM_UNAVAILABLE", "STORE_UNAVAILABLE", "AUDIT_UNAVAILABLE",
		"AGENT_IDENTITY_INVALID", "MANIFEST_MISMATCH", "KEY_APP_MISMATCH",
	}
	var got []string
	for _, r := range AllReasons() {
		got = append(got, string(r))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("reasons mismatch:\n got %v\nwant %v", got, want)
	}
}

func TestKeyStateZeroIsMissing(t *testing.T) {
	var k KeyState
	if k != KeyMissing || KeyEmpty == KeyMissing || KeyEnabled == KeyEmpty {
		t.Fatal("KeyState constants wrong")
	}
}

func TestErrUnavailable(t *testing.T) {
	if !errors.Is(Deny(502, ReasonSCMUnavailable).WithErr(ErrUnavailable), ErrUnavailable) {
		t.Fatal("ErrUnavailable not reachable")
	}
}
