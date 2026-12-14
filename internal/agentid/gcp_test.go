package agentid

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/idtoken"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

const brokerURL = "https://broker.example.test"

func seg(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// testValidator verifies RS256 tokens against key, like idtoken.Validate does against Google's keys.
func testValidator(t *testing.T, key *rsa.PublicKey) validateFunc {
	return func(_ context.Context, tok, aud string) (*idtoken.Payload, error) {
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			return nil, errors.New("malformed")
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
			return nil, err
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, err
		}
		var p idtoken.Payload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &p.Claims); err != nil {
			return nil, err
		}
		if p.Audience != aud {
			return nil, errors.New("audience mismatch")
		}
		if p.Expires < time.Now().Unix() {
			return nil, errors.New("expired")
		}
		return &p, nil
	}
}

func signGCP(t *testing.T, priv *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	in := seg(t, map[string]any{"alg": "RS256", "typ": "JWT", "kid": "k1"}) + "." + seg(t, claims)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func gcpClaims(mut func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss": "https://accounts.google.com", "aud": brokerURL,
		"exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(),
		"sub": "1234567890", "email": "agent@p.iam.gserviceaccount.com", "email_verified": true,
	}
	if mut != nil {
		mut(c)
	}
	return c
}

func TestGCP(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	v := newGCP(brokerURL, testValidator(t, &priv.PublicKey))
	ctx := context.Background()

	p, err := v.Verify(ctx, signGCP(t, priv, gcpClaims(nil)))
	if err != nil || p.GCPServiceAccount != "agent@p.iam.gserviceaccount.com" || p.AWSRoleARN != "" {
		t.Fatalf("valid: %+v %v", p, err)
	}
	if !p.Matches(policy.AgentIdentity{GCPServiceAccount: "agent@p.iam.gserviceaccount.com"}) {
		t.Fatal("registered account should match")
	}
	if p.Matches(policy.AgentIdentity{GCPServiceAccount: "other@p.iam.gserviceaccount.com"}) {
		t.Fatal("different registered account matched")
	}
	if p, err = v.Verify(ctx, signGCP(t, priv, gcpClaims(func(c map[string]any) { c["iss"] = "accounts.google.com" }))); err != nil || p.GCPServiceAccount == "" {
		t.Fatalf("bare issuer form: %+v %v", p, err)
	}

	bad := map[string]string{
		"wrong audience":    signGCP(t, priv, gcpClaims(func(c map[string]any) { c["aud"] = "https://evil.example" })),
		"wrong issuer":      signGCP(t, priv, gcpClaims(func(c map[string]any) { c["iss"] = "https://evil.example" })),
		"unverified email":  signGCP(t, priv, gcpClaims(func(c map[string]any) { c["email_verified"] = false })),
		"missing verified":  signGCP(t, priv, gcpClaims(func(c map[string]any) { delete(c, "email_verified") })),
		"string verified":   signGCP(t, priv, gcpClaims(func(c map[string]any) { c["email_verified"] = "true" })),
		"missing email":     signGCP(t, priv, gcpClaims(func(c map[string]any) { delete(c, "email") })),
		"expired":           signGCP(t, priv, gcpClaims(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() })),
		"wrong signing key": signGCP(t, other, gcpClaims(nil)),
		"garbage":           "not-a-token",
	}
	for name, tok := range bad {
		if _, err := v.Verify(ctx, tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
