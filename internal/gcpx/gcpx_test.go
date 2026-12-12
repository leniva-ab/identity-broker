package gcpx_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/gcpx"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestWrapTransient(t *testing.T) {
	for _, c := range []codes.Code{codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Internal} {
		err := gcpx.Wrap("op", status.Error(c, "boom"))
		if !errors.Is(err, core.ErrUnavailable) {
			t.Fatalf("%v: not ErrUnavailable: %v", c, err)
		}
	}
}

func TestWrapDeadline(t *testing.T) {
	if !errors.Is(gcpx.Wrap("op", fmt.Errorf("x: %w", context.DeadlineExceeded)), core.ErrUnavailable) {
		t.Fatal("a deadline is a transient failure")
	}
}

func TestWrapPermanent(t *testing.T) {
	for _, c := range []codes.Code{codes.NotFound, codes.PermissionDenied, codes.InvalidArgument, codes.AlreadyExists} {
		err := gcpx.Wrap("op", status.Error(c, "boom"))
		if errors.Is(err, core.ErrUnavailable) || err == nil {
			t.Fatalf("%v: wrongly transient: %v", c, err)
		}
	}
	if gcpx.Wrap("op", nil) != nil {
		t.Fatal("nil must stay nil")
	}
	plain := fmt.Errorf("plain")
	if got := gcpx.Wrap("op", plain); !errors.Is(got, plain) {
		t.Fatalf("original error lost: %v", got)
	}
}

func TestIs(t *testing.T) {
	if !gcpx.Is(status.Error(codes.NotFound, "x"), codes.NotFound) || gcpx.Is(nil, codes.NotFound) {
		t.Fatal("Is wrong")
	}
}
