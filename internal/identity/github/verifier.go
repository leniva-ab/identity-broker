// Package github verifies GitHub Actions OIDC tokens.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

const maxJWKSBytes = 1 << 20

// VerifierOptions configures a Verifier. Zero durations take the defaults.
type VerifierOptions struct {
	Issuer     string
	Audience   string
	JWKSURL    string
	HTTPClient *http.Client
	Now        func() time.Time
	MaxAge     time.Duration // default 5m
	Leeway     time.Duration // default 60s
	MinRefresh time.Duration // default 60s
	KeySetTTL  time.Duration // default 1h
	MaxStale   time.Duration // default 6h
}

// Verifier implements core.IdentityVerifier for GitHub Actions tokens.
type Verifier struct {
	o VerifierOptions

	mu          sync.RWMutex
	keys        map[string]*rsa.PublicKey
	lastOK      time.Time
	lastAttempt time.Time
	attempted   bool

	// refreshMu makes refresh single-flight: waiters re-check the cache.
	refreshMu sync.Mutex
}

var _ core.IdentityVerifier = (*Verifier)(nil)

// NewVerifier builds a Verifier.
func NewVerifier(o VerifierOptions) *Verifier {
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxAge == 0 {
		o.MaxAge = 5 * time.Minute
	}
	if o.Leeway == 0 {
		o.Leeway = 60 * time.Second
	}
	if o.MinRefresh == 0 {
		o.MinRefresh = 60 * time.Second
	}
	if o.KeySetTTL == 0 {
		o.KeySetTTL = time.Hour
	}
	if o.MaxStale == 0 {
		o.MaxStale = 6 * time.Hour
	}
	return &Verifier{o: o, keys: map[string]*rsa.PublicKey{}}
}

func invalid(format string, a ...any) error {
	return core.Deny(401, core.ReasonOIDCInvalid).WithErr(fmt.Errorf(format, a...))
}

func expired(format string, a ...any) error {
	return core.Deny(401, core.ReasonOIDCExpired).WithErr(fmt.Errorf(format, a...))
}

// Verify checks signature, iss, aud, exp, nbf and iat, then maps the claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (core.Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return core.Claims{}, invalid("token is not a three-part jwt")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &hdr); err != nil {
		return core.Claims{}, invalid("header: %v", err)
	}
	if hdr.Alg != "RS256" {
		return core.Claims{}, invalid("unsupported alg")
	}
	if hdr.Kid == "" {
		return core.Claims{}, invalid("missing kid")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) == 0 {
		return core.Claims{}, invalid("bad signature encoding")
	}
	key, err := v.key(ctx, hdr.Kid)
	if err != nil {
		return core.Claims{}, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return core.Claims{}, invalid("signature mismatch")
	}
	var payload map[string]json.RawMessage
	if err := decodeSegment(parts[1], &payload); err != nil {
		return core.Claims{}, invalid("payload: %v", err)
	}
	return v.claims(payload)
}

func decodeSegment(seg string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func (v *Verifier) lookup(kid string) (k *rsa.PublicKey, ok bool, lastOK time.Time) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	k, ok = v.keys[kid]
	return k, ok, v.lastOK
}

// key returns the key for kid. It refreshes the JWKS on an unknown kid or a
// key set older than KeySetTTL, at most once per MinRefresh, single-flight.
func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if k, ok, lastOK := v.lookup(kid); ok && v.o.Now().Sub(lastOK) < v.o.KeySetTTL {
		return k, nil
	}
	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()
	now := v.o.Now()
	k, ok, lastOK := v.lookup(kid)
	if ok && now.Sub(lastOK) < v.o.KeySetTTL {
		return k, nil
	}
	v.mu.RLock()
	allowed := !v.attempted || now.Sub(v.lastAttempt) >= v.o.MinRefresh
	v.mu.RUnlock()
	if allowed {
		// Detached so a disconnecting caller cannot dodge the MinRefresh charge.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		v.mu.Lock()
		v.lastAttempt, v.attempted = now, true
		v.mu.Unlock()
		keys, err := v.fetch(fctx)
		if err == nil {
			v.mu.Lock()
			v.keys, v.lastOK = keys, now
			v.mu.Unlock()
			if nk, found := keys[kid]; found {
				return nk, nil
			}
			return nil, invalid("unknown kid")
		}
		if !ok {
			return nil, invalid("jwks fetch: %v", err)
		}
	}
	if ok && now.Sub(lastOK) < v.o.MaxStale {
		return k, nil
	}
	if ok {
		return nil, invalid("key set too stale")
	}
	return nil, invalid("unknown kid")
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.o.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.o.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSBytes {
		return nil, errors.New("jwks too large")
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Use string `json:"use"`
			Alg string `json:"alg"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(n) == 0 || len(e) == 0 || len(e) > 4 {
			continue
		}
		exp := new(big.Int).SetBytes(e)
		if !exp.IsInt64() || exp.Int64() < 3 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks has no usable keys")
	}
	return keys, nil
}

func (v *Verifier) claims(p map[string]json.RawMessage) (core.Claims, error) {
	var c core.Claims
	var err error
	str := func(name string, required bool) string {
		if err != nil {
			return ""
		}
		var s string
		s, err = stringClaim(p, name, required)
		return s
	}
	id := func(name string) int64 {
		if err != nil {
			return 0
		}
		var n int64
		n, err = idClaim(p, name)
		return n
	}

	c.Issuer = str("iss", true)
	if err == nil && c.Issuer != v.o.Issuer {
		return core.Claims{}, invalid("issuer mismatch")
	}
	if err == nil {
		if !v.audClaim(p["aud"]) {
			return core.Claims{}, invalid("audience mismatch")
		}
		c.Audience = v.o.Audience
	}
	c.Subject = str("sub", false)
	c.JTI = str("jti", true)
	c.Repository = str("repository", false)
	c.Ref = str("ref", false)
	c.JobWorkflowRef = str("job_workflow_ref", false)
	c.JobWorkflowSHA = str("job_workflow_sha", false)
	c.WorkflowRef = str("workflow_ref", false)
	c.EventName = str("event_name", false)
	c.Environment = str("environment", false)
	c.RunnerEnvironment = str("runner_environment", false)
	c.SHA = str("sha", false)
	c.RunID = str("run_id", false)
	c.RunAttempt = str("run_attempt", false)
	c.Actor = str("actor", false)
	c.RepositoryOwnerID = id("repository_owner_id")
	c.RepositoryID = id("repository_id")
	c.ActorID = id("actor_id")
	if err == nil {
		c.RefProtected, err = boolClaim(p, "ref_protected")
	}
	if err != nil {
		return core.Claims{}, err
	}
	if c.RepositoryOwnerID == 0 || c.RepositoryID == 0 {
		return core.Claims{}, invalid("missing repository_owner_id or repository_id")
	}

	exp, eerr := timeClaim(p, "exp", true)
	iat, ierr := timeClaim(p, "iat", true)
	nbf, nerr := timeClaim(p, "nbf", false)
	for _, e := range []error{eerr, ierr, nerr} {
		if e != nil {
			return core.Claims{}, e
		}
	}
	c.ExpiresAt, c.IssuedAt, c.NotBefore = exp, iat, nbf

	now := v.o.Now()
	if !now.Before(exp) {
		return core.Claims{}, expired("token expired")
	}
	if !nbf.IsZero() && nbf.After(now.Add(v.o.Leeway)) {
		return core.Claims{}, expired("token not yet valid")
	}
	if iat.After(now.Add(v.o.Leeway)) {
		return core.Claims{}, invalid("iat in the future")
	}
	if now.Sub(iat) > v.o.MaxAge {
		return core.Claims{}, expired("token older than max age")
	}
	return c, nil
}

func stringClaim(p map[string]json.RawMessage, name string, required bool) (string, error) {
	raw, ok := p[name]
	if !ok || bytes.Equal(raw, []byte("null")) {
		if required {
			return "", invalid("missing %s", name)
		}
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		var n json.Number
		if json.Unmarshal(raw, &n) == nil && (name == "run_id" || name == "run_attempt") {
			return n.String(), nil
		}
		return "", invalid("%s is not a string", name)
	}
	if required && s == "" {
		return "", invalid("missing %s", name)
	}
	return s, nil
}

// idClaim accepts a JSON string of digits (GitHub's form) or a native integer.
func idClaim(p map[string]json.RawMessage, name string) (int64, error) {
	raw, ok := p[name]
	if !ok || bytes.Equal(raw, []byte("null")) {
		if name == "actor_id" {
			return 0, nil
		}
		return 0, invalid("missing %s", name)
	}
	txt := string(raw)
	var s string
	if json.Unmarshal(raw, &s) == nil {
		txt = s
	}
	n, err := strconv.ParseInt(txt, 10, 64)
	if err != nil || n <= 0 {
		return 0, invalid("%s is not a positive integer", name)
	}
	return n, nil
}

func boolClaim(p map[string]json.RawMessage, name string) (bool, error) {
	raw, ok := p[name]
	if !ok || bytes.Equal(raw, []byte("null")) {
		return false, nil
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b, nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		switch s {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, invalid("%s is not a boolean", name)
}

// audClaim accepts aud as a string or an array that contains the audience.
func (v *Verifier) audClaim(raw json.RawMessage) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one != "" && one == v.o.Audience
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a != "" && a == v.o.Audience {
				return true
			}
		}
	}
	return false
}

func timeClaim(p map[string]json.RawMessage, name string, required bool) (time.Time, error) {
	raw, ok := p[name]
	if !ok || bytes.Equal(raw, []byte("null")) {
		if required {
			return time.Time{}, invalid("missing %s", name)
		}
		return time.Time{}, nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil {
		return time.Time{}, invalid("%s is not a number", name)
	}
	return time.Unix(int64(f), 0).UTC(), nil
}
