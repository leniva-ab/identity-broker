package core

import (
	"context"
	"time"
)

type IdentityVerifier interface {
	Verify(ctx context.Context, raw string) (Claims, error)
}

type KeyCustody interface {
	SignPKCS1v15SHA256(ctx context.Context, keyRef string, digest [32]byte) ([]byte, error)
	Import(ctx context.Context, keyRef string, pkcs8DER []byte) error
	Describe(ctx context.Context, keyRef string) (KeyState, error)
}

type StateStore interface {
	// Reserve returns false when a live entry exists; expired entries are replaceable.
	Reserve(ctx context.Context, kind, key string, expiresAt time.Time) (bool, error)
	PutRegistration(ctx context.Context, r Registration) error
	GetRegistration(ctx context.Context, ownerID int64, role string) (Registration, bool, error)
	GetRegistrationByAppID(ctx context.Context, appID int64) (Registration, bool, error)
	PutOnboardingState(ctx context.Context, s OnboardingState) error
	// ConsumeOnboardingState is an atomic read+delete; an expired state returns false.
	ConsumeOnboardingState(ctx context.Context, state string, now time.Time) (OnboardingState, bool, error)
}

type AuditLog interface {
	Write(ctx context.Context, r AuditRecord) error
}

type SecretStore interface {
	Get(ctx context.Context, name string) ([]byte, error)
	Put(ctx context.Context, name string, value []byte) error
}
