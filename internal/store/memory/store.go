// Package memory is an in-process StateStore for tests and local runs.
package memory

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

type regKey struct {
	owner int64
	role  string
}

type reserveKey struct{ kind, key string }

// Store implements core.StateStore.
type Store struct {
	now func() time.Time

	mu       sync.Mutex
	reserved map[reserveKey]time.Time
	regs     map[regKey]core.Registration
	byApp    map[int64]regKey
	states   map[string]core.OnboardingState
}

var _ core.StateStore = (*Store)(nil)

// NewStore returns a store that reads the real clock.
func NewStore() *Store { return NewStoreWithClock(time.Now) }

// NewStoreWithClock returns a store whose Reserve expiry reads now.
func NewStoreWithClock(now func() time.Time) *Store {
	return &Store{
		now:      now,
		reserved: map[reserveKey]time.Time{},
		regs:     map[regKey]core.Registration{},
		byApp:    map[int64]regKey{},
		states:   map[string]core.OnboardingState{},
	}
}

func (s *Store) Reserve(_ context.Context, kind, key string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := reserveKey{kind, key}
	if exp, ok := s.reserved[k]; ok && !exp.Before(s.now()) {
		return false, nil
	}
	s.reserved[k] = expiresAt
	return true, nil
}

func (s *Store) Release(_ context.Context, kind, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.reserved, reserveKey{kind, key})
	return nil
}

func (s *Store) DeleteRegistration(_ context.Context, ownerID int64, role string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := regKey{ownerID, role}
	if old, ok := s.regs[k]; ok {
		delete(s.byApp, old.AppID)
		delete(s.regs, k)
	}
	return nil
}

func (s *Store) PutRegistration(_ context.Context, r core.Registration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := regKey{r.OwnerID, r.Role}
	if owner, ok := s.byApp[r.AppID]; ok && owner != k {
		return fmt.Errorf("app id %d already registered under another owner or role", r.AppID)
	}
	if old, ok := s.regs[k]; ok {
		delete(s.byApp, old.AppID)
	}
	s.regs[k] = r
	s.byApp[r.AppID] = k
	return nil
}

func (s *Store) GetRegistration(_ context.Context, ownerID int64, role string) (core.Registration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.regs[regKey{ownerID, role}]
	return r, ok, nil
}

func (s *Store) GetRegistrationByAppID(_ context.Context, appID int64) (core.Registration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.byApp[appID]
	if !ok {
		return core.Registration{}, false, nil
	}
	return s.regs[k], true, nil
}

func (s *Store) PutOnboardingState(_ context.Context, st core.OnboardingState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[st.State] = st
	return nil
}

func (s *Store) ConsumeOnboardingState(_ context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[state]
	if !ok {
		return core.OnboardingState{}, false, nil
	}
	delete(s.states, state)
	if st.ExpiresAt.Before(now) {
		return core.OnboardingState{}, false, nil
	}
	return st, true, nil
}

func (s *Store) PeekOnboardingState(_ context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.states[state]
	if !ok || st.ExpiresAt.Before(now) {
		return core.OnboardingState{}, false, nil
	}
	return st, true, nil
}
