// Package memory is an in-process StateStore for tests and local runs.
package memory

import (
	"context"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

type regKey struct {
	owner int64
	role  string
}

type regEntry struct {
	reg core.Registration
	seq uint64
}

type reserveKey struct{ kind, key string }

// Store implements core.StateStore.
type Store struct {
	now func() time.Time

	mu       sync.Mutex
	seq      uint64
	reserved map[reserveKey]time.Time
	regs     map[regKey]regEntry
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
		regs:     map[regKey]regEntry{},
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

func (s *Store) PutRegistration(_ context.Context, r core.Registration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	s.regs[regKey{r.OwnerID, r.Role}] = regEntry{reg: r, seq: s.seq}
	return nil
}

func (s *Store) GetRegistration(_ context.Context, ownerID int64, role string) (core.Registration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.regs[regKey{ownerID, role}]
	return e.reg, ok, nil
}

func (s *Store) GetRegistrationByAppID(_ context.Context, appID int64) (core.Registration, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best regEntry
	found := false
	for _, e := range s.regs {
		if e.reg.AppID == appID && (!found || e.seq > best.seq) {
			best, found = e, true
		}
	}
	return best.reg, found, nil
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
