package webhook

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// secretTTL bounds how long a webhook secret is served from memory, so a rotation reaches
// the router without a restart.
const secretTTL = 5 * time.Minute

type cachedSecret struct {
	value   []byte
	expires time.Time
}

// secretCache keeps webhook secrets per secret name. Errors and empty values are never cached.
type secretCache struct {
	mu      sync.Mutex
	entries map[string]cachedSecret
}

// secret returns a copy of the secret and whether it came from the cache. fresh skips the cache.
func (rt *Router) secret(ctx context.Context, name string, fresh bool) (value []byte, cached bool, err error) {
	c := &rt.cache
	now := rt.d.Now()
	if !fresh {
		c.mu.Lock()
		e, ok := c.entries[name]
		c.mu.Unlock()
		if ok && now.Before(e.expires) {
			return slices.Clone(e.value), true, nil
		}
	}
	v, err := rt.d.Secrets.Get(ctx, name)
	if err != nil {
		return nil, false, err
	}
	if len(v) == 0 {
		return nil, false, core.ErrNotFound
	}
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]cachedSecret{}
	}
	c.entries[name] = cachedSecret{value: slices.Clone(v), expires: now.Add(secretTTL)}
	c.mu.Unlock()
	return slices.Clone(v), false, nil
}
