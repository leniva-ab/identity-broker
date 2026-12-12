package fake_test

import (
	"testing"

	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/fake"
)

func TestFakeCustodyContract(t *testing.T) {
	contracttest.RunKeyCustody(t, func(t *testing.T) (core.KeyCustody, func(string)) {
		c := fake.New()
		return c, c.Create
	})
}
