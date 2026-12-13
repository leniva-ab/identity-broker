// Package firestore is a core.StateStore on Cloud Firestore.
package firestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/gcpx"
	"google.golang.org/grpc/codes"
)

// maxAttempts lets many concurrent Reserve calls on one document retry until each has a verdict.
const maxAttempts = 60

const (
	colOnboarding = "onboarding_states"
	colRegs       = "registrations"
	colAppIDs     = "registration_app_ids"
)

// Store implements core.StateStore. Every collection name starts with the prefix.
type Store struct {
	client *firestore.Client
	prefix string
	now    func() time.Time
}

var _ core.StateStore = (*Store)(nil)

// Option configures New.
type Option func(*Store)

// WithClock sets the time source Reserve compares expiry against; nil keeps time.Now.
func WithClock(now func() time.Time) Option {
	return func(s *Store) {
		if now != nil {
			s.now = now
		}
	}
}

// New connects to the default database of project. With FIRESTORE_EMULATOR_HOST set the
// client talks to the emulator without credentials.
func New(ctx context.Context, project, prefix string, opts ...Option) (*Store, error) {
	c, err := firestore.NewClient(ctx, project)
	if err != nil {
		return nil, fmt.Errorf("firestore client: %w", err)
	}
	return NewWithClient(c, prefix, opts...), nil
}

// NewWithClient wraps an existing client; Close closes it.
func NewWithClient(c *firestore.Client, prefix string, opts ...Option) *Store {
	s := &Store{client: c, prefix: prefix, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	return s
}

// Close releases the Firestore client.
func (s *Store) Close() error { return s.client.Close() }

type registrationDoc struct {
	OwnerID  int64  `firestore:"owner_id"`
	Role     string `firestore:"role"`
	AppID    int64  `firestore:"app_id"`
	ClientID string `firestore:"client_id"`
	Slug     string `firestore:"slug"`
	KeyRef   string `firestore:"key_ref"`
	Status   string `firestore:"status"`
}

type stateDoc struct {
	State      string    `firestore:"state"`
	OwnerID    int64     `firestore:"owner_id"`
	OwnerLogin string    `firestore:"owner_login"`
	Role       string    `firestore:"role"`
	Rotate     bool      `firestore:"rotate"`
	KeyRef     string    `firestore:"key_ref"`
	ExpiresAt  time.Time `firestore:"expires_at"`
}

func (s *Store) coll(name string) *firestore.CollectionRef {
	return s.client.Collection(s.prefix + name)
}

func (s *Store) tx(ctx context.Context, f func(context.Context, *firestore.Transaction) error) error {
	return s.client.RunTransaction(ctx, f, firestore.MaxAttempts(maxAttempts))
}

// docID hashes a caller-chosen string into a valid, fixed-length document id.
func docID(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func regID(ownerID int64, role string) (string, error) {
	if role == "" || strings.ContainsAny(role, "/") {
		return "", fmt.Errorf("invalid role %q", role)
	}
	return strconv.FormatInt(ownerID, 10) + "-" + role, nil
}

// Reserve claims (kind, key) until expiresAt. The collection is the kind (for example jti or delivery).
func (s *Store) Reserve(ctx context.Context, kind, key string, expiresAt time.Time) (bool, error) {
	if kind == "" || strings.Contains(kind, "/") {
		return false, fmt.Errorf("invalid reserve kind %q", kind)
	}
	ref := s.coll(kind).Doc(docID(key))
	won := false
	err := s.tx(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		won = false
		snap, err := tx.Get(ref)
		switch {
		case err == nil:
			exp, ok := snap.Data()["expires_at"].(time.Time)
			if ok && !exp.Before(s.now()) {
				return nil
			}
		case !gcpx.Is(err, codes.NotFound):
			return err
		}
		won = true
		return tx.Set(ref, map[string]any{"key": key, "expires_at": expiresAt.UTC()})
	})
	if err != nil {
		return false, gcpx.Wrap("firestore reserve", err)
	}
	return won, nil
}

// Release deletes the reservation of (kind, key).
func (s *Store) Release(ctx context.Context, kind, key string) error {
	if kind == "" || strings.Contains(kind, "/") {
		return fmt.Errorf("invalid reserve kind %q", kind)
	}
	if _, err := s.coll(kind).Doc(docID(key)).Delete(ctx); err != nil && !gcpx.Is(err, codes.NotFound) {
		return gcpx.Wrap("firestore release", err)
	}
	return nil
}

// DeleteRegistration removes the registration and its App ID index entry in one transaction.
func (s *Store) DeleteRegistration(ctx context.Context, ownerID int64, role string) error {
	id, err := regID(ownerID, role)
	if err != nil {
		return err
	}
	regRef := s.coll(colRegs).Doc(id)
	err = s.tx(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		snap, err := tx.Get(regRef)
		if gcpx.Is(err, codes.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var old registrationDoc
		if err := snap.DataTo(&old); err != nil {
			return err
		}
		if err := tx.Delete(s.coll(colAppIDs).Doc(strconv.FormatInt(old.AppID, 10))); err != nil {
			return err
		}
		return tx.Delete(regRef)
	})
	if err != nil {
		return gcpx.Wrap("firestore delete registration", err)
	}
	return nil
}

func (s *Store) PutRegistration(ctx context.Context, r core.Registration) error {
	id, err := regID(r.OwnerID, r.Role)
	if err != nil {
		return err
	}
	regRef := s.coll(colRegs).Doc(id)
	newApp := s.coll(colAppIDs).Doc(strconv.FormatInt(r.AppID, 10))
	err = s.tx(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		oldSnap, err := tx.Get(regRef)
		var old *registrationDoc
		switch {
		case err == nil:
			old = &registrationDoc{}
			if err := oldSnap.DataTo(old); err != nil {
				return err
			}
		case !gcpx.Is(err, codes.NotFound):
			return err
		}
		ownerSnap, err := tx.Get(newApp)
		switch {
		case err == nil:
			owner, _ := ownerSnap.Data()["key"].(string)
			if owner != id {
				return fmt.Errorf("app id %d already registered under another owner or role", r.AppID)
			}
		case !gcpx.Is(err, codes.NotFound):
			return err
		}
		if old != nil && old.AppID != r.AppID {
			if err := tx.Delete(s.coll(colAppIDs).Doc(strconv.FormatInt(old.AppID, 10))); err != nil {
				return err
			}
		}
		if err := tx.Set(regRef, registrationDoc(r)); err != nil {
			return err
		}
		return tx.Set(newApp, map[string]any{"key": id})
	})
	if err != nil {
		return gcpx.Wrap("firestore put registration", err)
	}
	return nil
}

func (s *Store) GetRegistration(ctx context.Context, ownerID int64, role string) (core.Registration, bool, error) {
	id, err := regID(ownerID, role)
	if err != nil {
		return core.Registration{}, false, nil
	}
	snap, err := s.coll(colRegs).Doc(id).Get(ctx)
	if gcpx.Is(err, codes.NotFound) {
		return core.Registration{}, false, nil
	}
	if err != nil {
		return core.Registration{}, false, gcpx.Wrap("firestore get registration", err)
	}
	return decodeReg(snap)
}

func (s *Store) GetRegistrationByAppID(ctx context.Context, appID int64) (core.Registration, bool, error) {
	var out core.Registration
	found := false
	err := s.tx(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		out, found = core.Registration{}, false
		idx, err := tx.Get(s.coll(colAppIDs).Doc(strconv.FormatInt(appID, 10)))
		if gcpx.Is(err, codes.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		key, _ := idx.Data()["key"].(string)
		snap, err := tx.Get(s.coll(colRegs).Doc(key))
		if gcpx.Is(err, codes.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		out, found, err = decodeReg(snap)
		return err
	})
	if err != nil {
		return core.Registration{}, false, gcpx.Wrap("firestore get registration by app id", err)
	}
	return out, found, nil
}

func decodeReg(snap *firestore.DocumentSnapshot) (core.Registration, bool, error) {
	var d registrationDoc
	if err := snap.DataTo(&d); err != nil {
		return core.Registration{}, false, fmt.Errorf("decode registration: %w", err)
	}
	return core.Registration(d), true, nil
}

func (s *Store) PutOnboardingState(ctx context.Context, st core.OnboardingState) error {
	if st.State == "" {
		return errors.New("onboarding state is empty")
	}
	d := stateDoc{
		State: st.State, OwnerID: st.OwnerID, OwnerLogin: st.OwnerLogin, Role: st.Role,
		Rotate: st.Rotate, KeyRef: st.KeyRef, ExpiresAt: st.ExpiresAt.UTC(),
	}
	if _, err := s.coll(colOnboarding).Doc(docID(st.State)).Set(ctx, d); err != nil {
		return gcpx.Wrap("firestore put onboarding state", err)
	}
	return nil
}

func (s *Store) ConsumeOnboardingState(ctx context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	ref := s.coll(colOnboarding).Doc(docID(state))
	var out core.OnboardingState
	ok := false
	err := s.tx(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		out, ok = core.OnboardingState{}, false
		snap, err := tx.Get(ref)
		if gcpx.Is(err, codes.NotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := tx.Delete(ref); err != nil {
			return err
		}
		st, err := decodeState(snap)
		if err != nil {
			return err
		}
		if st.ExpiresAt.Before(now) {
			return nil
		}
		out, ok = st, true
		return nil
	})
	if err != nil {
		return core.OnboardingState{}, false, gcpx.Wrap("firestore consume onboarding state", err)
	}
	return out, ok, nil
}

func (s *Store) PeekOnboardingState(ctx context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	snap, err := s.coll(colOnboarding).Doc(docID(state)).Get(ctx)
	if gcpx.Is(err, codes.NotFound) {
		return core.OnboardingState{}, false, nil
	}
	if err != nil {
		return core.OnboardingState{}, false, gcpx.Wrap("firestore peek onboarding state", err)
	}
	st, err := decodeState(snap)
	if err != nil {
		return core.OnboardingState{}, false, err
	}
	if st.ExpiresAt.Before(now) {
		return core.OnboardingState{}, false, nil
	}
	return st, true, nil
}

func decodeState(snap *firestore.DocumentSnapshot) (core.OnboardingState, error) {
	var d stateDoc
	if err := snap.DataTo(&d); err != nil {
		return core.OnboardingState{}, fmt.Errorf("decode onboarding state: %w", err)
	}
	return core.OnboardingState{
		State: d.State, OwnerID: d.OwnerID, OwnerLogin: d.OwnerLogin, Role: d.Role,
		Rotate: d.Rotate, KeyRef: d.KeyRef, ExpiresAt: d.ExpiresAt,
	}, nil
}
