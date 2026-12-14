package gcpkms

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestCustodyContract_FakeServer runs the shared KeyCustody suite against an in-process
// Cloud KMS fake; the real API is only exercised in Phase 3 (SP-1).
func TestCustodyContract_FakeServer(t *testing.T) {
	contracttest.RunKeyCustody(t, func(t *testing.T) (core.KeyCustody, func(string)) {
		f, c := newFakeKMS(t)
		return NewWithClient(c, testKeyRing, WithPollInterval(time.Millisecond)), f.createKey
	})
}

// TestImportCreatesJobAndWrapsKey_FakeServer checks the import job and algorithm; the
// real API is only exercised in Phase 3.
func TestImportCreatesJobAndWrapsKey_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	kc := NewWithClient(c, testKeyRing, WithPollInterval(time.Millisecond), WithProtectionLevel(kmspb.ProtectionLevel_HSM))
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	if err := kc.Import(context.Background(), "k", der); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jobRequests) != 1 || len(f.imports) != 1 {
		t.Fatalf("jobs=%d imports=%d, want 1 each", len(f.jobRequests), len(f.imports))
	}
	jr := f.jobRequests[0]
	if jr.Parent != testKeyRing || jr.ImportJob.ImportMethod != kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256 ||
		jr.ImportJob.ProtectionLevel != kmspb.ProtectionLevel_HSM {
		t.Fatalf("job request: %+v", jr)
	}
	if ir := f.imports[0]; ir.Algorithm != kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256 || ir.Parent != testKeyRing+"/cryptoKeys/k" {
		t.Fatalf("import request: %+v", ir)
	}
}

// TestImportRejectsBadKeys_FakeServer: only RSA 2048 PKCS#8 is imported; the real API is only
// exercised in Phase 3.
func TestImportRejectsBadKeys_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	kc := NewWithClient(c, testKeyRing, WithPollInterval(time.Millisecond))
	if err := kc.Import(context.Background(), "k", []byte("junk")); err == nil {
		t.Fatal("junk must fail")
	}
	p3072, _ := rsa.GenerateKey(rand.Reader, 3072)
	der, _ := x509.MarshalPKCS8PrivateKey(p3072)
	if err := kc.Import(context.Background(), "k", der); err == nil {
		t.Fatal("rsa 3072 must fail")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.jobRequests) != 0 {
		t.Fatal("a bad key must be rejected before any import job is created")
	}
}

// TestImportFailedVersionIsError_FakeServer: real API only in Phase 3.
func TestImportFailedVersionIsError_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	f.failImport = true
	kc := NewWithClient(c, testKeyRing, WithPollInterval(time.Millisecond))
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	if err := kc.Import(context.Background(), "k", der); err == nil {
		t.Fatal("IMPORT_FAILED must be an error")
	}
}

// TestImportWaitIsBoundedByContext_FakeServer: a job that never turns ACTIVE ends with the
// context; real API only in Phase 3.
func TestImportWaitIsBoundedByContext_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	f.pendingGets = 1 << 30
	kc := NewWithClient(c, testKeyRing, WithPollInterval(time.Millisecond), WithImportTimeout(50*time.Millisecond))
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	start := time.Now()
	err := kc.Import(context.Background(), "k", der)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v, want a timely error", err, time.Since(start))
	}
}

// TestSignRefusesAmbiguousVersions_FakeServer: two ENABLED versions fail closed; real API only
// in Phase 3.
func TestSignRefusesAmbiguousVersions_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	name := testKeyRing + "/cryptoKeys/k"
	f.keys[name] = []*fakeVersion{
		{name: name + "/cryptoKeyVersions/1", state: kmspb.CryptoKeyVersion_ENABLED, key: key},
		{name: name + "/cryptoKeyVersions/2", state: kmspb.CryptoKeyVersion_ENABLED, key: key},
	}
	kc := NewWithClient(c, testKeyRing)
	if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", sha256.Sum256([]byte("x"))); err == nil {
		t.Fatal("two enabled versions must fail closed")
	}
}

// TestSignIgnoresDisabledVersions_FakeServer: only the ENABLED version signs; real API only in
// Phase 3.
func TestSignIgnoresDisabledVersions_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	name := testKeyRing + "/cryptoKeys/k"
	f.keys[name] = []*fakeVersion{
		{name: name + "/cryptoKeyVersions/1", state: kmspb.CryptoKeyVersion_DESTROYED},
		{name: name + "/cryptoKeyVersions/2", state: kmspb.CryptoKeyVersion_ENABLED, key: key},
	}
	kc := NewWithClient(c, testKeyRing)
	if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", sha256.Sum256([]byte("x"))); err != nil {
		t.Fatal(err)
	}
}

// TestTransientErrorsMapToErrUnavailable_FakeServer: real API only in Phase 3.
func TestTransientErrorsMapToErrUnavailable_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	name := testKeyRing + "/cryptoKeys/k"
	f.keys[name] = []*fakeVersion{{name: name + "/cryptoKeyVersions/1", state: kmspb.CryptoKeyVersion_ENABLED, key: key}}
	c.CallOptions.AsymmetricSign = nil // gax would otherwise retry Unavailable for a minute
	kc := NewWithClient(c, testKeyRing)
	for _, code := range []codes.Code{codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Internal} {
		f.signErr = status.Error(code, "x")
		_, err := kc.SignPKCS1v15SHA256(context.Background(), "k", sha256.Sum256([]byte("x")))
		if !errors.Is(err, core.ErrUnavailable) {
			t.Fatalf("%v: err=%v, want ErrUnavailable", code, err)
		}
	}
	f.signErr = status.Error(codes.PermissionDenied, "x")
	if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", sha256.Sum256([]byte("x"))); err == nil || errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("permission denied must not be ErrUnavailable: %v", err)
	}
}

func TestKeyRefValidation_FakeServer(t *testing.T) {
	_, c := newFakeKMS(t)
	kc := NewWithClient(c, testKeyRing)
	for _, ref := range []string{"", "a/b", ".."} {
		if _, err := kc.Describe(context.Background(), ref); err == nil {
			t.Fatalf("ref %q must be rejected", ref)
		}
	}
}

// TestSignCachesResolvedVersion_FakeServer: a second sign inside the TTL does not list
// versions; after the TTL it does. Real API only in Phase 3.
func TestSignCachesResolvedVersion_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	name := testKeyRing + "/cryptoKeys/k"
	f.keys[name] = []*fakeVersion{{name: name + "/cryptoKeyVersions/1", state: kmspb.CryptoKeyVersion_ENABLED, key: key}}
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	kc := NewWithClient(c, testKeyRing, WithClock(func() time.Time { return now }))
	sign := func() {
		t.Helper()
		if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", sha256.Sum256([]byte("x"))); err != nil {
			t.Fatal(err)
		}
	}
	sign()
	sign()
	if f.listCalls != 1 {
		t.Fatalf("listCalls=%d inside the TTL, want 1", f.listCalls)
	}
	now = now.Add(versionTTL + time.Second)
	sign()
	if f.listCalls != 2 {
		t.Fatalf("listCalls=%d after the TTL, want 2", f.listCalls)
	}
}

// TestSignErrorInvalidatesCache_FakeServer: after a rotation the failed sign drops the cache
// and re-resolves once; real API only in Phase 3.
func TestSignErrorInvalidatesCache_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	name := testKeyRing + "/cryptoKeys/k"
	v1 := &fakeVersion{name: name + "/cryptoKeyVersions/1", state: kmspb.CryptoKeyVersion_ENABLED, key: key}
	f.keys[name] = []*fakeVersion{v1}
	kc := NewWithClient(c, testKeyRing)
	d := sha256.Sum256([]byte("x"))
	if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", d); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	v1.state = kmspb.CryptoKeyVersion_DISABLED
	f.keys[name] = append(f.keys[name], &fakeVersion{name: name + "/cryptoKeyVersions/2", state: kmspb.CryptoKeyVersion_ENABLED, key: key})
	f.mu.Unlock()
	if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", d); err != nil {
		t.Fatalf("sign after rotation: %v", err)
	}
	if f.listCalls != 2 {
		t.Fatalf("listCalls=%d, want 2 (one re-resolve)", f.listCalls)
	}
	// Nothing enabled any more: the single retry must not loop.
	f.mu.Lock()
	for _, v := range f.keys[name] {
		v.state = kmspb.CryptoKeyVersion_DISABLED
	}
	f.mu.Unlock()
	if _, err := kc.SignPKCS1v15SHA256(context.Background(), "k", d); err == nil {
		t.Fatal("no enabled version must fail")
	}
}

func TestAbsoluteKeyRef_FakeServer(t *testing.T) {
	f, c := newFakeKMS(t)
	f.createKey("k")
	kc := NewWithClient(c, "projects/other/locations/l/keyRings/r")
	st, err := kc.Describe(context.Background(), testKeyRing+"/cryptoKeys/k")
	if err != nil || st != core.KeyEmpty {
		t.Fatalf("absolute ref in another ring: state %v, err %v", st, err)
	}
	for _, ref := range []string{"projects/p/keyRings/r/cryptoKeys/k", testKeyRing + "/cryptoKeys/a/b", testKeyRing + "/cryptoKeys/.."} {
		if _, err := kc.Describe(context.Background(), ref); err == nil {
			t.Errorf("ref %q must be rejected", ref)
		}
	}
}
