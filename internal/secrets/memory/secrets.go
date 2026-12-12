// Package memory is an in-process SecretStore for tests and local runs.
package memory

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Secrets implements core.SecretStore.
type Secrets struct {
	mu sync.Mutex
	m  map[string][]byte
}

var _ core.SecretStore = (*Secrets)(nil)

// NewSecrets returns an empty store.
func NewSecrets() *Secrets { return &Secrets{m: map[string][]byte{}} }

func (s *Secrets) Get(_ context.Context, name string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[name]
	if !ok {
		return nil, fmt.Errorf("secret %q: %w", name, core.ErrNotFound)
	}
	return slices.Clone(v), nil
}

func (s *Secrets) Put(_ context.Context, name string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[name] = slices.Clone(value)
	return nil
}
