package webhook_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestWebhookSecretFromOwnerStore(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	ref := "projects/owner-proj/locations/global/keyRings/broker/cryptoKeys/leniva-ab-deps-approve"
	name := "projects/owner-proj/secrets/leniva-ab-deps-approve-webhook"
	if got := config.SecretNameForKey(ref); got != name {
		t.Fatalf("secret name=%q, want %q", got, name)
	}
	_ = f.st.PutRegistration(context.Background(), core.Registration{
		OwnerID: ownerID, Role: "deps-approve", AppID: depsAppID, KeyRef: ref, Status: "registered",
	})
	if err := f.secrets.Put(context.Background(), name, f.secret); err != nil {
		t.Fatal(err)
	}
	f.secretReads = nil
	if w := f.send(opts{}); w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	if len(f.secretReads) != 1 || f.secretReads[0] != name {
		t.Fatalf("secret reads=%v, want [%s]", f.secretReads, name)
	}
}

func TestWebhookSecretCacheExpires(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	clock := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	f.now = func() time.Time { return clock }
	for i := 0; i < 2; i++ {
		if w := f.send(opts{}); w.Code != 200 {
			t.Fatalf("status=%d", w.Code)
		}
	}
	if n := len(f.secretReads); n != 1 {
		t.Fatalf("reads within TTL=%d, want 1", n)
	}
	clock = clock.Add(5*time.Minute - time.Second)
	f.send(opts{})
	if n := len(f.secretReads); n != 1 {
		t.Fatalf("reads just before TTL=%d, want 1", n)
	}
	clock = clock.Add(time.Second)
	if w := f.send(opts{}); w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	if n := len(f.secretReads); n != 2 {
		t.Fatalf("reads after TTL=%d, want 2", n)
	}
}

func TestWebhookSecretErrorIsNotCached(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	f.secretErr = fmt.Errorf("%w: down", core.ErrUnavailable)
	if w := f.send(opts{}); w.Code != 503 {
		t.Fatalf("status=%d, want 503", w.Code)
	}
	f.secretErr = nil
	if w := f.send(opts{}); w.Code != 200 {
		t.Fatalf("status=%d, want 200 once the store is back", w.Code)
	}
}

func TestWebhookSecretRotationRereadsOnce(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	name := config.SecretNameForKey(config.KeyRef(ownerID, "deps-approve"))
	if w := f.send(opts{}); w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	rotated := []byte("rotated-secret-value-0123456789")
	if err := f.secrets.Put(context.Background(), name, rotated); err != nil {
		t.Fatal(err)
	}
	f.secretReads = nil
	if w := f.send(opts{secret: rotated}); w.Code != 200 {
		t.Fatalf("status=%d, want 200 after rotation", w.Code)
	}
	if len(f.secretReads) != 1 {
		t.Fatalf("reads=%d, want 1 re-read", len(f.secretReads))
	}

	f.secretReads = nil
	if w := f.send(opts{secret: []byte("wrong-secret-value-0123456789")}); w.Code != 401 {
		t.Fatalf("status=%d, want 401", w.Code)
	}
	if len(f.secretReads) != 1 {
		t.Fatalf("reads after a cached bad signature=%d, want 1 (cache hit, then one re-read)", len(f.secretReads))
	}
}

func TestWebhookSecretFreshReadIsNotRepeated(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	if w := f.send(opts{secret: []byte("wrong-secret-value-0123456789")}); w.Code != 401 {
		t.Fatalf("status=%d, want 401", w.Code)
	}
	if len(f.secretReads) != 1 {
		t.Fatalf("reads=%d, want 1: a fresh read is not repeated", len(f.secretReads))
	}
}
