// Package contracttest holds adapter-agnostic contract suites.
package contracttest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// RunKeyCustody checks a KeyCustody adapter. newCustody returns the adapter and
// a function that creates an empty key slot for a ref.
func RunKeyCustody(t *testing.T, newCustody func(t *testing.T) (core.KeyCustody, func(keyRef string))) {
	t.Helper()
	ctx := context.Background()
	kc, create := newCustody(t)

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("contract payload"))

	st, err := kc.Describe(ctx, "unknown")
	if err != nil || st != core.KeyMissing {
		t.Fatalf("unknown ref: state=%v err=%v, want KeyMissing", st, err)
	}

	create("k1")
	if st, err := kc.Describe(ctx, "k1"); err != nil || st != core.KeyEmpty {
		t.Fatalf("after create: state=%v err=%v, want KeyEmpty", st, err)
	}
	if _, err := kc.SignPKCS1v15SHA256(ctx, "k1", digest); err == nil {
		t.Fatal("sign on empty key must fail")
	}
	if err := kc.Import(ctx, "missing-slot", der); err == nil {
		t.Fatal("import into missing slot must fail")
	}

	if err := kc.Import(ctx, "k1", der); err != nil {
		t.Fatalf("import: %v", err)
	}
	if st, err := kc.Describe(ctx, "k1"); err != nil || st != core.KeyEnabled {
		t.Fatalf("after import: state=%v err=%v, want KeyEnabled", st, err)
	}

	sig, err := kc.SignPKCS1v15SHA256(ctx, "k1", digest)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("signature does not verify: %v", err)
	}

	if err := kc.Import(ctx, "k1", der); err == nil {
		t.Fatal("second import into enabled key must fail")
	}
}
