package agentid

import (
	"context"
	"errors"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

func TestMatches(t *testing.T) {
	sa := "agent@p.iam.gserviceaccount.com"
	role := "arn:aws:iam::123456789012:role/agent"
	cases := []struct {
		name string
		p    Principal
		a    policy.AgentIdentity
		want bool
	}{
		{"gcp match", Principal{GCPServiceAccount: sa}, policy.AgentIdentity{GCPServiceAccount: sa}, true},
		{"gcp mismatch", Principal{GCPServiceAccount: "other@p.iam.gserviceaccount.com"}, policy.AgentIdentity{GCPServiceAccount: sa}, false},
		{"aws match", Principal{AWSRoleARN: role}, policy.AgentIdentity{AWSRoleARN: role}, true},
		{"aws vs gcp registered", Principal{AWSRoleARN: role}, policy.AgentIdentity{GCPServiceAccount: sa}, false},
		{"path role matches", Principal{AWSRoleARN: role}, policy.AgentIdentity{AWSRoleARN: "arn:aws:iam::123456789012:role/svc/team/agent"}, true},
		{"other account same name", Principal{AWSRoleARN: role}, policy.AgentIdentity{AWSRoleARN: "arn:aws:iam::999999999999:role/svc/agent"}, false},
		{"malformed registered arn", Principal{AWSRoleARN: role}, policy.AgentIdentity{AWSRoleARN: "role/agent"}, false},
		{"both empty", Principal{}, policy.AgentIdentity{}, false},
		{"empty principal", Principal{}, policy.AgentIdentity{GCPServiceAccount: sa}, false},
		{"case differs", Principal{GCPServiceAccount: "AGENT@p.iam.gserviceaccount.com"}, policy.AgentIdentity{GCPServiceAccount: sa}, false},
	}
	for _, c := range cases {
		if got := c.p.Matches(c.a); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

type stubIDV struct {
	c   core.Claims
	err error
}

func (s stubIDV) Verify(context.Context, string) (core.Claims, error) { return s.c, s.err }

func TestFake(t *testing.T) {
	ctx := context.Background()
	p, err := NewFake(stubIDV{c: core.Claims{Subject: "agent@p.iam.gserviceaccount.com"}}).Verify(ctx, "tok")
	if err != nil || p.GCPServiceAccount != "agent@p.iam.gserviceaccount.com" || p.AWSRoleARN != "" {
		t.Fatalf("gcp: %+v %v", p, err)
	}
	p, err = NewFake(stubIDV{c: core.Claims{Subject: "arn:aws:iam::123456789012:role/agent"}}).Verify(ctx, "tok")
	if err != nil || p.AWSRoleARN != "arn:aws:iam::123456789012:role/agent" || p.GCPServiceAccount != "" {
		t.Fatalf("aws: %+v %v", p, err)
	}
	if _, err = NewFake(stubIDV{}).Verify(ctx, "tok"); err == nil {
		t.Fatal("empty sub accepted")
	}
	boom := errors.New("boom")
	if _, err = NewFake(stubIDV{err: boom}).Verify(ctx, "tok"); !errors.Is(err, boom) {
		t.Fatalf("err not propagated: %v", err)
	}
}
