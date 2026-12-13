// Package oplog is the broker's operational log: structured lines for denials and failures.
// A line names the audit ID, reason, matcher, role and owner and a coarse error class. It never
// carries an error's text, which adapters may fill with request data, nor any token or key.
package oplog

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// New returns a JSON logger on w.
func New(w io.Writer) *slog.Logger { return slog.New(slog.NewJSONHandler(w, nil)) }

// Nop returns a logger that drops everything; services use it when none is given.
func Nop() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// Or returns l, or a dropping logger when l is nil.
func Or(l *slog.Logger) *slog.Logger {
	if l == nil {
		return Nop()
	}
	return l
}

// Class names the kind of an error without its text: the type of the innermost cause, plus
// whether it is a transient or a not-found failure.
func Class(err error) string {
	if err == nil {
		return ""
	}
	root := err
	for {
		next := errors.Unwrap(root)
		if next == nil {
			break
		}
		root = next
	}
	class := fmt.Sprintf("%T", root)
	if errors.Is(err, core.ErrUnavailable) {
		class += "+unavailable"
	}
	if errors.Is(err, core.ErrNotFound) {
		class += "+not_found"
	}
	return class
}

// Deny logs a refused request.
func Deny(l *slog.Logger, auditID string, be *core.BrokerError, role string, owner int64) {
	attrs := []any{"audit_id", auditID, "reason", string(be.Reason), "matcher", be.Matcher, "role", role, "owner_id", owner}
	if be.Err != nil {
		attrs = append(attrs, "error_class", Class(be.Err))
	}
	Or(l).LogAttrs(context.Background(), slog.LevelWarn, "request denied", toAttrs(attrs)...)
}

// Failure logs an error that did not end the request: a failed audit write, revoke or answer.
func Failure(l *slog.Logger, msg, auditID string, err error, kv ...any) {
	attrs := append([]any{"audit_id", auditID, "error_class", Class(err)}, kv...)
	Or(l).LogAttrs(context.Background(), slog.LevelError, msg, toAttrs(attrs)...)
}

func toAttrs(kv []any) []slog.Attr {
	out := make([]slog.Attr, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		k, _ := kv[i].(string)
		out = append(out, slog.Any(k, kv[i+1]))
	}
	return out
}
