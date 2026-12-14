package onboarding_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The broker never holds a key: its only way into custody is to look and to sign (SPEC §7). The
// onboarding package must not be able to import one, so its source never names the import call or
// the full custody interface.
func TestOnboardingSourceNeverImportsKeys(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no source files: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{".Import(", "KeyCustody.Import", "core.KeyCustody"} {
			if strings.Contains(string(b), banned) {
				t.Errorf("%s references %q", f, banned)
			}
		}
	}
}
