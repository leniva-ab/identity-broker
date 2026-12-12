package core_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/fake"
)

func TestBuildAppJWT(t *testing.T) {
	ctx := context.Background()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	kc := fake.New()
	kc.Create("app")
	if err := kc.Import(ctx, "app", der); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)

	tok, err := core.BuildAppJWT(ctx, kc, "app", 123, now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("parts = %d", len(parts))
	}
	dec := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var hdr map[string]string
	if err := json.Unmarshal(dec(parts[0]), &hdr); err != nil {
		t.Fatal(err)
	}
	if len(hdr) != 2 || hdr["alg"] != "RS256" || hdr["typ"] != "JWT" {
		t.Fatalf("header = %v", hdr)
	}
	var claims struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(dec(parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Iss != "123" {
		t.Fatalf("iss = %q", claims.Iss)
	}
	if claims.Iat != now.Unix()-60 || claims.Exp-claims.Iat != 600 {
		t.Fatalf("iat=%d exp=%d", claims.Iat, claims.Exp)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], dec(parts[2])); err != nil {
		t.Fatalf("signature: %v", err)
	}
}

func TestBuildAppJWTSignError(t *testing.T) {
	kc := fake.New()
	kc.Create("empty")
	if _, err := core.BuildAppJWT(context.Background(), kc, "empty", 1, time.Now()); err == nil {
		t.Fatal("want error")
	}
}
