// Package gcpfake holds TEST-ONLY stand-ins for the GCP services that have no local emulator
// (Cloud KMS and Secret Manager), backed by the Firestore emulator so that separate broker
// processes share them the way they share the real services. They keep private keys and secrets
// in plain Firestore documents: never use them outside the compose end-to-end suite.
package gcpfake

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"slices"

	"cloud.google.com/go/firestore"
	"github.com/leniva-ab/identity-broker/internal/core"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	colKeys    = "test_only_custody"
	colSecrets = "test_only_secrets"
)

type keyDoc struct {
	PKCS8 []byte `firestore:"pkcs8"`
}

type secretDoc struct {
	Value []byte `firestore:"value"`
}

// Custody is a core.KeyCustody that keeps keys in Firestore; an empty pkcs8 field is an empty slot.
type Custody struct{ c *firestore.Client }

var _ core.KeyCustody = (*Custody)(nil)

// NewCustody wraps a Firestore client; the client must point at the emulator.
func NewCustody(c *firestore.Client) *Custody { return &Custody{c: c} }

// Create makes an empty key slot; an existing slot is left untouched. It has no error result
// because it satisfies app.SlotCreator; a failed create shows up as a missing key later.
func (k *Custody) Create(keyRef string) {
	_, err := k.c.Collection(colKeys).Doc(keyRef).Create(context.Background(), keyDoc{})
	if err != nil && status.Code(err) != codes.AlreadyExists {
		log.Printf("gcpfake: create key slot %q: %v", keyRef, err)
	}
}

func (k *Custody) load(ctx context.Context, keyRef string) (*keyDoc, error) {
	snap, err := k.c.Collection(colKeys).Doc(keyRef).Get(ctx)
	if status.Code(err) == codes.NotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", core.ErrUnavailable, err)
	}
	var d keyDoc
	if err := snap.DataTo(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

func (k *Custody) SignPKCS1v15SHA256(ctx context.Context, keyRef string, digest [32]byte) ([]byte, error) {
	d, err := k.load(ctx, keyRef)
	if err != nil {
		return nil, err
	}
	if d == nil || len(d.PKCS8) == 0 {
		return nil, fmt.Errorf("key %q: not enabled", keyRef)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(d.PKCS8)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an RSA key")
	}
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
}

func (k *Custody) Import(ctx context.Context, keyRef string, pkcs8DER []byte) error {
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8DER)
	if err != nil {
		return fmt.Errorf("parse pkcs8: %w", err)
	}
	if key, ok := parsed.(*rsa.PrivateKey); !ok || key.N.BitLen() != 2048 {
		return errors.New("key must be RSA 2048")
	}
	ref := k.c.Collection(colKeys).Doc(keyRef)
	return k.c.RunTransaction(ctx, func(ctx context.Context, tx *firestore.Transaction) error {
		snap, err := tx.Get(ref)
		if status.Code(err) == codes.NotFound {
			return fmt.Errorf("key %q: no such slot", keyRef)
		}
		if err != nil {
			return err
		}
		var d keyDoc
		if err := snap.DataTo(&d); err != nil {
			return err
		}
		if len(d.PKCS8) != 0 {
			return fmt.Errorf("key %q: already enabled", keyRef)
		}
		return tx.Set(ref, keyDoc{PKCS8: slices.Clone(pkcs8DER)})
	})
}

func (k *Custody) Describe(ctx context.Context, keyRef string) (core.KeyState, error) {
	d, err := k.load(ctx, keyRef)
	switch {
	case err != nil:
		return core.KeyMissing, err
	case d == nil:
		return core.KeyMissing, nil
	case len(d.PKCS8) == 0:
		return core.KeyEmpty, nil
	}
	return core.KeyEnabled, nil
}

// Secrets is a core.SecretStore that keeps values in Firestore.
type Secrets struct{ c *firestore.Client }

var _ core.SecretStore = (*Secrets)(nil)

// NewSecrets wraps a Firestore client; the client must point at the emulator.
func NewSecrets(c *firestore.Client) *Secrets { return &Secrets{c: c} }

func (s *Secrets) Get(ctx context.Context, name string) ([]byte, error) {
	snap, err := s.c.Collection(colSecrets).Doc(name).Get(ctx)
	if status.Code(err) == codes.NotFound {
		return nil, fmt.Errorf("secret %q: %w", name, core.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", core.ErrUnavailable, err)
	}
	var d secretDoc
	if err := snap.DataTo(&d); err != nil {
		return nil, err
	}
	return d.Value, nil
}

func (s *Secrets) Put(ctx context.Context, name string, value []byte) error {
	if _, err := s.c.Collection(colSecrets).Doc(name).Set(ctx, secretDoc{Value: slices.Clone(value)}); err != nil {
		return fmt.Errorf("%w: %w", core.ErrUnavailable, err)
	}
	return nil
}
