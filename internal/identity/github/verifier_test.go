package github_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/identity/github"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

const audience = "ibroker.test"

var epoch = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

type fixture struct {
	iss *oidc.Issuer
	v   *github.Verifier
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{iss: oidc.NewIssuer(t), now: epoch}
	f.v = github.NewVerifier(github.VerifierOptions{
		Issuer:     f.iss.URL,
		Audience:   audience,
		JWKSURL:    f.iss.JWKSURL,
		HTTPClient: http.DefaultClient,
		Now:        func() time.Time { return f.now },
	})
	return f
}

func (f *fixture) claims(mut func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss": f.iss.URL, "aud": audience,
		"exp": f.now.Add(5 * time.Minute).Unix(),
		"nbf": f.now.Unix(), "iat": f.now.Unix(),
		"jti":                 "jti-1",
		"repository":          "acme/app",
		"repository_id":       "123",
		"repository_owner_id": "456",
		"ref":                 "refs/heads/main",
		"ref_protected":       "true",
		"job_workflow_ref":    "acme/wf/.github/workflows/r.yml@refs/heads/main",
		"job_workflow_sha":    "abc123",
		"workflow_ref":        "acme/app/.github/workflows/ci.yml@refs/heads/main",
		"event_name":          "push",
		"environment":         "prod",
		"runner_environment":  "github-hosted",
		"sha":                 "def456",
		"run_id":              "789",
		"run_attempt":         "2",
		"actor":               "octo",
		"actor_id":            "42",
	}
	if mut != nil {
		mut(c)
	}
	return c
}

func TestVerifyValid(t *testing.T) {
	f := newFixture(t)
	got, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(nil)))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	want := core.Claims{
		Issuer: f.iss.URL, Audience: audience, JTI: "jti-1",
		Repository: "acme/app", Ref: "refs/heads/main",
		JobWorkflowRef: "acme/wf/.github/workflows/r.yml@refs/heads/main", JobWorkflowSHA: "abc123",
		WorkflowRef: "acme/app/.github/workflows/ci.yml@refs/heads/main", EventName: "push",
		Environment: "prod", RunnerEnvironment: "github-hosted", SHA: "def456",
		RunID: "789", RunAttempt: "2", Actor: "octo",
		RepositoryOwnerID: 456, RepositoryID: 123, ActorID: 42, RefProtected: true,
		IssuedAt: f.now, NotBefore: f.now, ExpiresAt: f.now.Add(5 * time.Minute),
	}
	if got != want {
		t.Fatalf("claims mismatch\n got %+v\nwant %+v", got, want)
	}
}

func TestVerifyNativeForms(t *testing.T) {
	f := newFixture(t)
	tok := f.iss.Sign(f.claims(func(c map[string]any) {
		c["repository_id"], c["repository_owner_id"], c["actor_id"] = 123, 456, 42
		c["ref_protected"] = true
		c["aud"] = []string{"other", audience}
	}))
	got, err := f.v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.RepositoryID != 123 || got.RepositoryOwnerID != 456 || got.ActorID != 42 || !got.RefProtected {
		t.Fatalf("native forms not mapped: %+v", got)
	}
}

func rawToken(header, claims map[string]any, sig []byte) string {
	return oidc.Segment(header) + "." + oidc.Segment(claims) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestRejects(t *testing.T) {
	type tc struct {
		name   string
		reason core.Reason
		token  func(f *fixture) string
	}
	signed := func(mut func(map[string]any)) func(*fixture) string {
		return func(f *fixture) string { return f.iss.Sign(f.claims(mut)) }
	}
	cases := []tc{
		{"wrong iss", core.ReasonOIDCInvalid, signed(func(c map[string]any) { c["iss"] = "https://evil.example" })},
		{"wrong aud", core.ReasonOIDCInvalid, signed(func(c map[string]any) { c["aud"] = "someone-else" })},
		{"aud array without audience", core.ReasonOIDCInvalid, signed(func(c map[string]any) { c["aud"] = []string{"a", "b"} })},
		{"missing aud", core.ReasonOIDCInvalid, signed(func(c map[string]any) { delete(c, "aud") })},
		{"missing owner id", core.ReasonOIDCInvalid, signed(func(c map[string]any) { delete(c, "repository_owner_id") })},
		{"missing repository id", core.ReasonOIDCInvalid, signed(func(c map[string]any) { delete(c, "repository_id") })},
		{"non-numeric owner id", core.ReasonOIDCInvalid, signed(func(c map[string]any) { c["repository_owner_id"] = "12x" })},
		{"missing jti", core.ReasonOIDCInvalid, signed(func(c map[string]any) { delete(c, "jti") })},
		{"missing exp", core.ReasonOIDCInvalid, signed(func(c map[string]any) { delete(c, "exp") })},
		{"missing iat", core.ReasonOIDCInvalid, signed(func(c map[string]any) { delete(c, "iat") })},
		{"alg none", core.ReasonOIDCInvalid, func(f *fixture) string {
			return rawToken(map[string]any{"alg": "none", "kid": f.iss.Kid()}, f.claims(nil), nil)
		}},
		{"alg HS256", core.ReasonOIDCInvalid, func(f *fixture) string {
			secret := make([]byte, 32)
			_, _ = rand.Read(secret)
			h := map[string]any{"alg": "HS256", "kid": f.iss.Kid()}
			m := hmac.New(sha256.New, secret)
			m.Write([]byte(oidc.Segment(h) + "." + oidc.Segment(f.claims(nil))))
			return rawToken(h, f.claims(nil), m.Sum(nil))
		}},
		{"missing kid", core.ReasonOIDCInvalid, func(f *fixture) string {
			return f.iss.SignWithHeader(map[string]any{"alg": "RS256"}, f.claims(nil))
		}},
		{"expired", core.ReasonOIDCExpired, func(f *fixture) string {
			return f.iss.Sign(f.claims(func(c map[string]any) {
				c["exp"] = f.now.Add(-time.Second).Unix()
			}))
		}},
		{"iat too old", core.ReasonOIDCExpired, signed(func(c map[string]any) {
			c["iat"] = epoch.Add(-5*time.Minute - time.Second).Unix()
		})},
		{"iat in future", core.ReasonOIDCInvalid, signed(func(c map[string]any) {
			c["iat"] = epoch.Add(61 * time.Second).Unix()
		})},
		{"nbf in future", core.ReasonOIDCExpired, signed(func(c map[string]any) {
			c["nbf"] = epoch.Add(61 * time.Second).Unix()
		})},
		{"bad signature", core.ReasonOIDCInvalid, func(f *fixture) string {
			tok := f.iss.Sign(f.claims(nil))
			b := []byte(tok)
			if b[len(b)-3] == 'A' {
				b[len(b)-3] = 'B'
			} else {
				b[len(b)-3] = 'A'
			}
			return string(b)
		}},
		{"tampered payload", core.ReasonOIDCInvalid, func(f *fixture) string {
			good := f.iss.Sign(f.claims(nil))
			other := f.iss.Sign(f.claims(func(c map[string]any) { c["repository_owner_id"] = "999" }))
			return other[:len(other)-len(sigOf(other))] + sigOf(good)
		}},
		{"unknown kid", core.ReasonOIDCInvalid, func(f *fixture) string {
			return f.iss.SignWithHeader(map[string]any{"alg": "RS256", "kid": "nope"}, f.claims(nil))
		}},
		{"not a jwt", core.ReasonOIDCInvalid, func(*fixture) string { return "a.b" }},
		{"empty", core.ReasonOIDCInvalid, func(*fixture) string { return "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			_, err := f.v.Verify(context.Background(), c.token(f))
			var be *core.BrokerError
			if !errors.As(err, &be) {
				t.Fatalf("want BrokerError, got %v", err)
			}
			if be.Status != 401 || be.Reason != c.reason {
				t.Fatalf("got %d %s, want 401 %s", be.Status, be.Reason, c.reason)
			}
		})
	}
}

func sigOf(tok string) string {
	for i := len(tok) - 1; i >= 0; i-- {
		if tok[i] == '.' {
			return tok[i+1:]
		}
	}
	return ""
}

func TestAgeBoundary(t *testing.T) {
	f := newFixture(t)
	tok := f.iss.Sign(f.claims(func(c map[string]any) {
		c["iat"] = epoch.Add(-5 * time.Minute).Unix()
		c["nbf"] = epoch.Add(-5 * time.Minute).Unix()
	}))
	if _, err := f.v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("exactly 5m old must pass: %v", err)
	}
}

func TestLeewayBoundary(t *testing.T) {
	f := newFixture(t)
	tok := f.iss.Sign(f.claims(func(c map[string]any) {
		c["iat"] = epoch.Add(60 * time.Second).Unix()
		c["nbf"] = epoch.Add(60 * time.Second).Unix()
	}))
	if _, err := f.v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("60s skew must pass: %v", err)
	}
}

func TestUnknownKidRefreshLimited(t *testing.T) {
	f := newFixture(t)
	tok := f.iss.SignWithHeader(map[string]any{"alg": "RS256", "kid": "nope"}, f.claims(nil))
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.v.Verify(context.Background(), tok); err == nil {
				t.Error("unknown kid accepted")
			}
		}()
	}
	wg.Wait()
	if h := f.iss.JWKSHits(); h > 2 {
		t.Fatalf("jwks hit %d times, want <= 2", h)
	}
}

func TestRefreshAllowedAfterMinRefresh(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(nil))); err != nil {
		t.Fatal(err)
	}
	f.iss.Rotate()
	tok := f.iss.Sign(f.claims(nil))
	if _, err := f.v.Verify(context.Background(), tok); err == nil {
		t.Fatal("new kid must be refused until MinRefresh elapses")
	}
	f.now = f.now.Add(61 * time.Second)
	tok = f.iss.Sign(f.claims(func(c map[string]any) {
		c["iat"], c["nbf"] = f.now.Unix(), f.now.Unix()
		c["exp"] = f.now.Add(5 * time.Minute).Unix()
	}))
	if _, err := f.v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("after MinRefresh: %v", err)
	}
}

func TestRotation(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(nil))); err != nil {
		t.Fatal(err)
	}
	f.iss.Rotate()
	f.now = f.now.Add(2 * time.Minute)
	tok := f.iss.Sign(f.claims(func(c map[string]any) {
		c["iat"], c["nbf"] = f.now.Unix(), f.now.Unix()
		c["exp"] = f.now.Add(5 * time.Minute).Unix()
	}))
	if _, err := f.v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("rotated key must verify after one refresh: %v", err)
	}
}

func TestConcurrentRotationSingleFlight(t *testing.T) {
	f := newFixture(t)
	f.iss.Rotate()
	tok := f.iss.Sign(f.claims(nil))
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.v.Verify(context.Background(), tok); err != nil {
				t.Errorf("verify: %v", err)
			}
		}()
	}
	wg.Wait()
	if h := f.iss.JWKSHits(); h != 1 {
		t.Fatalf("jwks hit %d times, want 1", h)
	}
}

func TestFetchFailureFailsClosed(t *testing.T) {
	f := newFixture(t)
	tok := f.iss.Sign(f.claims(nil))
	v := github.NewVerifier(github.VerifierOptions{
		Issuer: f.iss.URL, Audience: audience, JWKSURL: f.iss.URL + "/missing",
		Now: func() time.Time { return f.now },
	})
	_, err := v.Verify(context.Background(), tok)
	var be *core.BrokerError
	if !errors.As(err, &be) || be.Reason != core.ReasonOIDCInvalid || be.Status != 401 {
		t.Fatalf("want 401 OIDC_INVALID, got %v", err)
	}
}

func (f *fixture) fresh() map[string]any {
	return f.claims(func(c map[string]any) {
		c["iat"], c["nbf"] = f.now.Unix(), f.now.Unix()
		c["exp"] = f.now.Add(5 * time.Minute).Unix()
	})
}

func TestRemovedKeyStopsVerifyingAfterTTL(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(nil))); err != nil {
		t.Fatal(err)
	}
	later := epoch.Add(61 * time.Minute)
	laterClaims := func() map[string]any {
		return f.claims(func(c map[string]any) {
			c["iat"], c["nbf"] = later.Unix(), later.Unix()
			c["exp"] = later.Add(5 * time.Minute).Unix()
		})
	}
	oldTok := f.iss.Sign(laterClaims())
	f.iss.Rotate()
	f.iss.DropOld()
	f.now = later
	if _, err := f.v.Verify(context.Background(), oldTok); err == nil {
		t.Fatal("dropped key still accepted after TTL")
	}
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(laterClaims())); err != nil {
		t.Fatalf("current key must verify: %v", err)
	}
}

func TestStaleKeySetWithinMaxStale(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(nil))); err != nil {
		t.Fatal(err)
	}
	f.iss.FailJWKS(true)
	f.now = f.now.Add(2 * time.Hour)
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(f.fresh())); err != nil {
		t.Fatalf("stale set within MaxStale must verify: %v", err)
	}
}

func TestStaleKeySetBeyondMaxStale(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(nil))); err != nil {
		t.Fatal(err)
	}
	f.iss.FailJWKS(true)
	f.now = f.now.Add(6*time.Hour + time.Minute)
	_, err := f.v.Verify(context.Background(), f.iss.Sign(f.fresh()))
	var be *core.BrokerError
	if !errors.As(err, &be) || be.Reason != core.ReasonOIDCInvalid {
		t.Fatalf("want OIDC_INVALID, got %v", err)
	}
}

func TestCanceledContextStillChargesRefresh(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tok := f.iss.SignWithHeader(map[string]any{"alg": "RS256", "kid": "nope"}, f.claims(nil))
	if _, err := f.v.Verify(ctx, tok); err == nil {
		t.Fatal("unknown kid accepted")
	}
	before := f.iss.JWKSHits()
	for range 5 {
		_, _ = f.v.Verify(context.Background(), tok)
	}
	if after := f.iss.JWKSHits(); after != before {
		t.Fatalf("jwks hits went %d -> %d within MinRefresh", before, after)
	}
}

func TestVerifySubject(t *testing.T) {
	f := newFixture(t)
	c, err := f.v.Verify(context.Background(), f.iss.Sign(f.claims(func(m map[string]any) { m["sub"] = "repo:acme/app:ref:refs/heads/main" })))
	if err != nil || c.Subject != "repo:acme/app:ref:refs/heads/main" {
		t.Fatalf("subject: %q %v", c.Subject, err)
	}
}
