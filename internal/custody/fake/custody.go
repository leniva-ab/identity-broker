// Package fake is an in-memory KeyCustody for tests and local runs.
package fake

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// Custody keeps keys in memory; a nil entry is an empty slot.
type Custody struct {
	mu    sync.Mutex
	slots map[string]*rsa.PrivateKey
}

var _ core.KeyCustody = (*Custody)(nil)

func New() *Custody {
	return &Custody{slots: map[string]*rsa.PrivateKey{}}
}

// Create makes an empty key slot; an existing slot is left untouched.
func (c *Custody) Create(keyRef string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.slots[keyRef]; !ok {
		c.slots[keyRef] = nil
	}
}

func (c *Custody) SignPKCS1v15SHA256(_ context.Context, keyRef string, digest [32]byte) ([]byte, error) {
	c.mu.Lock()
	key := c.slots[keyRef]
	c.mu.Unlock()
	if key == nil {
		return nil, fmt.Errorf("key %q: not enabled", keyRef)
	}
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
}

func (c *Custody) Import(_ context.Context, keyRef string, pkcs8DER []byte) error {
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8DER)
	if err != nil {
		return fmt.Errorf("parse pkcs8: %w", err)
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 {
		return errors.New("key must be RSA 2048")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cur, exists := c.slots[keyRef]
	if !exists {
		return fmt.Errorf("key %q: no such slot", keyRef)
	}
	if cur != nil {
		return fmt.Errorf("key %q: already enabled", keyRef)
	}
	c.slots[keyRef] = key
	return nil
}

func (c *Custody) Describe(_ context.Context, keyRef string) (core.KeyState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key, exists := c.slots[keyRef]
	switch {
	case !exists:
		return core.KeyMissing, nil
	case key == nil:
		return core.KeyEmpty, nil
	default:
		return core.KeyEnabled, nil
	}
}

// Reset empties an existing slot, standing in for an operator re-creating a retired key slot.
func (c *Custody) Reset(keyRef string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.slots[keyRef] = nil
}
