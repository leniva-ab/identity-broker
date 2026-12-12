// Package gcpx holds helpers shared by the GCP adapters.
package gcpx

import (
	"context"
	"errors"
	"fmt"

	"github.com/leniva-ab/identity-broker/internal/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Wrap adds the operation to err and marks transient gRPC failures with core.ErrUnavailable.
func Wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: %w: %w", op, core.ErrUnavailable, err)
	}
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Internal:
		return fmt.Errorf("%s: %w: %w", op, core.ErrUnavailable, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

// Is reports whether err carries the gRPC code c, also through wrapped errors.
func Is(err error, c codes.Code) bool { return err != nil && status.Code(err) == c }
