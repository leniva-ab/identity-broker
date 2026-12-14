package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/core"
)

type stub struct {
	p   agentid.Principal
	err error
}

func (s stub) Verify(context.Context, string) (agentid.Principal, error) { return s.p, s.err }

func vfOf(v agentid.Verifier) verifierFor {
	return func(string, string) (agentid.Verifier, error) { return v, nil }
}

func do(t *testing.T, vf verifierFor, in string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	rc := run(args, strings.NewReader(in), &out, &errb, vf)
	return rc, out.String(), errb.String()
}

const secret = "SECRET-TOKEN-VALUE"

func TestVerdicts(t *testing.T) {
	const sa = "agent@proj.iam.gserviceaccount.com"
	const role = "arn:aws:iam::123456789012:role/agent"
	cases := []struct {
		name     string
		args     []string
		v        stub
		wantRC   int
		wantOut  string
		wantNone string
	}{
		{"gcp match", []string{"-provider", "gcp", "-audience", "https://b", "-registered", sa}, stub{p: agentid.Principal{GCPServiceAccount: sa}}, 0, "verdict: ACCEPTED\nprincipal: " + sa + "\nmatches registered: true\n", ""},
		{"gcp other account", []string{"-provider", "gcp", "-audience", "https://b", "-registered", sa}, stub{p: agentid.Principal{GCPServiceAccount: "x@proj.iam.gserviceaccount.com"}}, 1, "matches registered: false", ""},
		{"aws path stripped", []string{"-provider", "aws", "-audience", "https://b", "-registered", "arn:aws:iam::123456789012:role/team/agent"}, stub{p: agentid.Principal{AWSRoleARN: role}}, 0, "principal: " + role + "\nmatches registered: true", ""},
		{"aws other role", []string{"-provider", "aws", "-audience", "https://b", "-registered", role}, stub{p: agentid.Principal{AWSRoleARN: "arn:aws:iam::123456789012:role/other"}}, 1, "matches registered: false", ""},
		{"rejected", []string{"-provider", "gcp", "-audience", "https://b", "-registered", sa}, stub{err: core.Deny(401, core.ReasonOIDCInvalid)}, 1, "verdict: REJECTED\nreason: " + string(core.ReasonOIDCInvalid) + "\n", "principal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rc, out, errs := do(t, vfOf(c.v), secret+"\n", c.args...)
			if rc != c.wantRC || !strings.Contains(out, c.wantOut) {
				t.Fatalf("rc=%d out=%q", rc, out)
			}
			if c.wantNone != "" && strings.Contains(out, c.wantNone) {
				t.Fatalf("out has %q: %q", c.wantNone, out)
			}
			if strings.Contains(out+errs, secret) {
				t.Fatal("token printed")
			}
		})
	}
}

func TestRejectionNeverPrintsCause(t *testing.T) {
	err := core.Deny(401, core.ReasonOIDCInvalid).WithErr(errString(secret))
	rc, out, errs := do(t, vfOf(stub{err: err}), secret, "-provider", "gcp", "-audience", "a", "-registered", "r")
	if rc != 1 || strings.Contains(out+errs, secret) {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errs)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestRealAWSVerifierRejectsGarbageOffline(t *testing.T) {
	rc, out, _ := do(t, realVerifier, "not-a-proof", "-provider", "aws", "-audience", "https://b", "-registered", "arn:aws:iam::1:role/a")
	if rc != 1 || !strings.Contains(out, "verdict: REJECTED") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"-provider", "gcp"},
		{"-provider", "azure", "-audience", "a", "-registered", "r"},
	} {
		if rc, _, _ := do(t, realVerifier, "x", args...); rc != 2 {
			t.Fatalf("%v: rc=%d", args, rc)
		}
	}
}
