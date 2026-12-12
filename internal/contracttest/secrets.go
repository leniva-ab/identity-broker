package contracttest

import (
	"context"
	"errors"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// RunSecretStore checks a SecretStore adapter.
func RunSecretStore(t *testing.T, newStore func(t *testing.T) core.SecretStore) {
	t.Helper()
	ctx := context.Background()

	t.Run("missing name wraps ErrNotFound", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Get(ctx, "absent"); !errors.Is(err, core.ErrNotFound) {
			t.Fatalf("err=%v, want wrapping core.ErrNotFound", err)
		}
	})

	t.Run("put then get", func(t *testing.T) {
		s := newStore(t)
		if err := s.Put(ctx, "n", []byte("v1")); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get(ctx, "n")
		if err != nil || string(got) != "v1" {
			t.Fatalf("got=%q err=%v", got, err)
		}
	})

	t.Run("put overwrites", func(t *testing.T) {
		s := newStore(t)
		_ = s.Put(ctx, "n", []byte("v1"))
		if err := s.Put(ctx, "n", []byte("v2")); err != nil {
			t.Fatal(err)
		}
		if got, _ := s.Get(ctx, "n"); string(got) != "v2" {
			t.Fatalf("got=%q, want v2", got)
		}
	})

	t.Run("names are independent", func(t *testing.T) {
		s := newStore(t)
		_ = s.Put(ctx, "a", []byte("1"))
		_ = s.Put(ctx, "b", []byte("2"))
		if got, _ := s.Get(ctx, "a"); string(got) != "1" {
			t.Fatalf("a=%q", got)
		}
	})

	t.Run("slices are copies", func(t *testing.T) {
		s := newStore(t)
		in := []byte("abc")
		_ = s.Put(ctx, "n", in)
		in[0] = 'X'
		got, _ := s.Get(ctx, "n")
		if string(got) != "abc" {
			t.Fatalf("stored value aliased the input: %q", got)
		}
		got[0] = 'Y'
		if again, _ := s.Get(ctx, "n"); string(again) != "abc" {
			t.Fatalf("stored value aliased the result: %q", again)
		}
	})
}
