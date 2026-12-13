package contracttest

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Clock is a settable clock for adapters that accept an injected time source.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock fixed at a stable instant.
func NewClock() *Clock {
	return &Clock{now: time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)}
}

// Now returns the current fake time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// RunStateStore checks a StateStore adapter. The factory returns a fresh store
// and the clock it reads; adapters on real server time return a nil Clock and
// only the expiry cases of Reserve are skipped.
func RunStateStore(t *testing.T, newStore func(t *testing.T) (core.StateStore, *Clock)) {
	t.Helper()
	ctx := context.Background()

	t.Run("reserve twice", func(t *testing.T) {
		s, clk := newStore(t)
		exp := baseTime(clk).Add(time.Hour)
		if ok, err := s.Reserve(ctx, "jti", "k", exp); err != nil || !ok {
			t.Fatalf("first reserve: ok=%v err=%v", ok, err)
		}
		if ok, err := s.Reserve(ctx, "jti", "k", exp); err != nil || ok {
			t.Fatalf("second reserve: ok=%v err=%v, want false", ok, err)
		}
	})

	t.Run("kinds are namespaces", func(t *testing.T) {
		s, clk := newStore(t)
		exp := baseTime(clk).Add(time.Hour)
		for _, kind := range []string{"jti", "nonce"} {
			if ok, err := s.Reserve(ctx, kind, "same", exp); err != nil || !ok {
				t.Fatalf("kind %s: ok=%v err=%v, want true", kind, ok, err)
			}
		}
		if ok, _ := s.Reserve(ctx, "jti", "same", exp); ok {
			t.Fatal("same kind and key must collide")
		}
	})

	t.Run("concurrent reserve one winner", func(t *testing.T) {
		s, clk := newStore(t)
		exp := baseTime(clk).Add(time.Hour)
		var wins, fails atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				ok, err := s.Reserve(ctx, "jti", "race", exp)
				if err != nil {
					fails.Add(1)
					return
				}
				if ok {
					wins.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if fails.Load() != 0 || wins.Load() != 1 {
			t.Fatalf("wins=%d errors=%d, want exactly 1 win and 0 errors", wins.Load(), fails.Load())
		}
	})

	t.Run("expired reserve is replaceable", func(t *testing.T) {
		s, clk := newStore(t)
		if clk == nil {
			t.Skip("adapter uses server time; expiry cannot be controlled")
		}
		if ok, err := s.Reserve(ctx, "jti", "k", clk.Now().Add(time.Minute)); err != nil || !ok {
			t.Fatalf("reserve: ok=%v err=%v", ok, err)
		}
		clk.Advance(2 * time.Minute)
		if ok, err := s.Reserve(ctx, "jti", "k", clk.Now().Add(time.Minute)); err != nil || !ok {
			t.Fatalf("re-reserve after expiry: ok=%v err=%v, want true", ok, err)
		}
		if ok, _ := s.Reserve(ctx, "jti", "k", clk.Now().Add(time.Minute)); ok {
			t.Fatal("replacement entry must be live")
		}
	})

	t.Run("registration round trip", func(t *testing.T) {
		s, _ := newStore(t)
		if _, ok, err := s.GetRegistration(ctx, 1, "release"); err != nil || ok {
			t.Fatalf("missing: ok=%v err=%v, want false", ok, err)
		}
		r := core.Registration{OwnerID: 1, Role: "release", AppID: 100, ClientID: "c", Slug: "s", KeyRef: "k", Status: "registered"}
		if err := s.PutRegistration(ctx, r); err != nil {
			t.Fatal(err)
		}
		got, ok, err := s.GetRegistration(ctx, 1, "release")
		if err != nil || !ok || got != r {
			t.Fatalf("got=%+v ok=%v err=%v, want %+v", got, ok, err, r)
		}
		if _, ok, _ := s.GetRegistration(ctx, 1, "other"); ok {
			t.Fatal("other role must not be found")
		}
		if _, ok, _ := s.GetRegistration(ctx, 2, "release"); ok {
			t.Fatal("other owner must not be found")
		}
		byApp, ok, err := s.GetRegistrationByAppID(ctx, 100)
		if err != nil || !ok || byApp != r {
			t.Fatalf("by app id: got=%+v ok=%v err=%v", byApp, ok, err)
		}
		if _, ok, _ := s.GetRegistrationByAppID(ctx, 999); ok {
			t.Fatal("unknown app id must not be found")
		}
	})

	t.Run("registration overwrite and rotation", func(t *testing.T) {
		s, _ := newStore(t)
		r := core.Registration{OwnerID: 1, Role: "release", AppID: 100, Status: "IMPORT_FAILED"}
		if err := s.PutRegistration(ctx, r); err != nil {
			t.Fatal(err)
		}
		r.Status = "registered"
		if err := s.PutRegistration(ctx, r); err != nil {
			t.Fatal(err)
		}
		if got, _, _ := s.GetRegistration(ctx, 1, "release"); got.Status != "registered" {
			t.Fatalf("status=%q, want overwrite to registered", got.Status)
		}
		r.AppID = 200
		if err := s.PutRegistration(ctx, r); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.GetRegistrationByAppID(ctx, 100); ok {
			t.Fatal("rotated registration must not be found by the old App ID")
		}
		if got, ok, _ := s.GetRegistrationByAppID(ctx, 200); !ok || got.AppID != 200 {
			t.Fatalf("new app id lookup: got=%+v ok=%v", got, ok)
		}
	})

	t.Run("app id belongs to one owner and role", func(t *testing.T) {
		s, _ := newStore(t)
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a", AppID: 10}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 2, Role: "a", AppID: 10}); err == nil {
			t.Fatal("duplicate app id under another owner must fail")
		}
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "b", AppID: 10}); err == nil {
			t.Fatal("duplicate app id under another role must fail")
		}
		if got, ok, _ := s.GetRegistrationByAppID(ctx, 10); !ok || got.OwnerID != 1 || got.Role != "a" {
			t.Fatalf("original registration disturbed: %+v ok=%v", got, ok)
		}
		if _, ok, _ := s.GetRegistration(ctx, 2, "a"); ok {
			t.Fatal("rejected put must not store anything")
		}
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a", AppID: 10, Status: "registered"}); err != nil {
			t.Fatalf("re-put of the same key and app id: %v", err)
		}
	})

	t.Run("rotation frees the old app id", func(t *testing.T) {
		s, _ := newStore(t)
		_ = s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a", AppID: 10})
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a", AppID: 11}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 2, Role: "b", AppID: 10}); err != nil {
			t.Fatalf("reuse of freed app id: %v", err)
		}
		if got, ok, _ := s.GetRegistrationByAppID(ctx, 10); !ok || got.OwnerID != 2 {
			t.Fatalf("app id 10: %+v ok=%v", got, ok)
		}
		if got, ok, _ := s.GetRegistrationByAppID(ctx, 11); !ok || got.OwnerID != 1 {
			t.Fatalf("app id 11: %+v ok=%v", got, ok)
		}
	})

	t.Run("delete registration frees the app id", func(t *testing.T) {
		s, _ := newStore(t)
		if err := s.DeleteRegistration(ctx, 1, "missing"); err != nil {
			t.Fatalf("delete of a missing registration: %v", err)
		}
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a@next", AppID: 30, Status: "pending"}); err != nil {
			t.Fatal(err)
		}
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a", AppID: 31, Status: "registered"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteRegistration(ctx, 1, "a@next"); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.GetRegistration(ctx, 1, "a@next"); ok {
			t.Fatal("deleted registration is still found")
		}
		if _, ok, _ := s.GetRegistrationByAppID(ctx, 30); ok {
			t.Fatal("deleted registration is still found by App ID")
		}
		if got, ok, _ := s.GetRegistration(ctx, 1, "a"); !ok || got.AppID != 31 {
			t.Fatalf("delete touched another registration: %+v ok=%v", got, ok)
		}
		// The freed App ID can take the live registration, as a promotion needs.
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "a", AppID: 30, Status: "registered"}); err != nil {
			t.Fatalf("reuse of a freed App ID: %v", err)
		}
		if got, ok, _ := s.GetRegistrationByAppID(ctx, 30); !ok || got.Role != "a" {
			t.Fatalf("app id 30: %+v ok=%v", got, ok)
		}
		if _, ok, _ := s.GetRegistrationByAppID(ctx, 31); ok {
			t.Fatal("replaced App ID is still found")
		}
	})

	t.Run("release makes a key reservable again", func(t *testing.T) {
		s, clk := newStore(t)
		exp := baseTime(clk).Add(time.Hour)
		if err := s.Release(ctx, "slot", "k"); err != nil {
			t.Fatalf("release of a missing entry: %v", err)
		}
		if ok, err := s.Reserve(ctx, "slot", "k", exp); err != nil || !ok {
			t.Fatalf("reserve: ok=%v err=%v", ok, err)
		}
		if ok, _ := s.Reserve(ctx, "slot", "k", exp); ok {
			t.Fatal("second reserve must lose")
		}
		if err := s.Release(ctx, "slot", "k"); err != nil {
			t.Fatal(err)
		}
		if ok, err := s.Reserve(ctx, "slot", "k", exp); err != nil || !ok {
			t.Fatalf("reserve after release: ok=%v err=%v", ok, err)
		}
	})

	t.Run("registration result is a copy", func(t *testing.T) {
		s, _ := newStore(t)
		if err := s.PutRegistration(ctx, core.Registration{OwnerID: 1, Role: "r", AppID: 5, Slug: "orig"}); err != nil {
			t.Fatal(err)
		}
		got, _, _ := s.GetRegistration(ctx, 1, "r")
		got.Slug = "mutated"
		got.AppID = 6
		again, ok, _ := s.GetRegistration(ctx, 1, "r")
		if !ok || again.Slug != "orig" || again.AppID != 5 {
			t.Fatalf("stored state changed: %+v", again)
		}
		if _, ok, _ := s.GetRegistrationByAppID(ctx, 5); !ok {
			t.Fatal("app id index changed through a returned copy")
		}
	})

	t.Run("onboarding state consumed once", func(t *testing.T) {
		s, clk := newStore(t)
		now := baseTime(clk)
		st := core.OnboardingState{State: "st1", OwnerID: 7, OwnerLogin: "acme", Role: "release", Rotate: true, ExpiresAt: now.Add(time.Hour)}
		if err := s.PutOnboardingState(ctx, st); err != nil {
			t.Fatal(err)
		}
		got, ok, err := s.ConsumeOnboardingState(ctx, "st1", now)
		if err != nil || !ok || !got.ExpiresAt.Equal(st.ExpiresAt) || got.OwnerID != 7 || got.OwnerLogin != "acme" || got.Role != "release" || !got.Rotate {
			t.Fatalf("first consume: got=%+v ok=%v err=%v", got, ok, err)
		}
		if _, ok, err := s.ConsumeOnboardingState(ctx, "st1", now); err != nil || ok {
			t.Fatalf("second consume: ok=%v err=%v, want false", ok, err)
		}
		if _, ok, _ := s.ConsumeOnboardingState(ctx, "unknown", now); ok {
			t.Fatal("unknown state must not be consumable")
		}
	})

	t.Run("consume removes state even when expired", func(t *testing.T) {
		s, clk := newStore(t)
		now := baseTime(clk)
		st := core.OnboardingState{State: "old", OwnerID: 7, ExpiresAt: now.Add(time.Minute)}
		if err := s.PutOnboardingState(ctx, st); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := s.ConsumeOnboardingState(ctx, "old", now.Add(time.Hour)); err != nil || ok {
			t.Fatalf("expired consume: ok=%v err=%v, want false", ok, err)
		}
		if _, ok, _ := s.ConsumeOnboardingState(ctx, "old", now); ok {
			t.Fatal("an expired state must stay gone")
		}
	})

	t.Run("peek does not consume", func(t *testing.T) {
		s, clk := newStore(t)
		now := baseTime(clk)
		st := core.OnboardingState{State: "pk", OwnerID: 7, Role: "release", KeyRef: "7-release-next", ExpiresAt: now.Add(time.Hour)}
		if err := s.PutOnboardingState(ctx, st); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			got, ok, err := s.PeekOnboardingState(ctx, "pk", now)
			if err != nil || !ok || got.KeyRef != "7-release-next" || got.OwnerID != 7 {
				t.Fatalf("peek %d: got=%+v ok=%v err=%v", i, got, ok, err)
			}
		}
		if _, ok, err := s.ConsumeOnboardingState(ctx, "pk", now); err != nil || !ok {
			t.Fatalf("consume after peek: ok=%v err=%v", ok, err)
		}
		if _, ok, _ := s.PeekOnboardingState(ctx, "pk", now); ok {
			t.Fatal("peek after consume must miss")
		}
	})

	t.Run("peek misses unknown and expired without removing", func(t *testing.T) {
		s, clk := newStore(t)
		now := baseTime(clk)
		if _, ok, err := s.PeekOnboardingState(ctx, "nope", now); err != nil || ok {
			t.Fatalf("unknown peek: ok=%v err=%v", ok, err)
		}
		if err := s.PutOnboardingState(ctx, core.OnboardingState{State: "ex", ExpiresAt: now.Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.PeekOnboardingState(ctx, "ex", now.Add(time.Hour)); ok {
			t.Fatal("expired peek must miss")
		}
		if _, ok, _ := s.PeekOnboardingState(ctx, "ex", now); !ok {
			t.Fatal("peek of an expired state must not remove it")
		}
	})

	t.Run("concurrent consume one winner", func(t *testing.T) {
		s, clk := newStore(t)
		now := baseTime(clk)
		if err := s.PutOnboardingState(ctx, core.OnboardingState{State: "c", ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		var wins atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, ok, err := s.ConsumeOnboardingState(ctx, "c", now); err == nil && ok {
					wins.Add(1)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 {
			t.Fatalf("wins=%d, want 1", wins.Load())
		}
	})
}

func baseTime(c *Clock) time.Time {
	if c != nil {
		return c.Now()
	}
	return time.Now()
}
