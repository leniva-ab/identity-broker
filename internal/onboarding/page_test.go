package onboarding

import (
	"testing"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

func TestManifestUsesWebhookURL(t *testing.T) {
	m := buildManifest(policy.Manifest{}, "n", "org-admin", "https://broker.example.com", "https://agent.example.com/", "https://smee.io/abc")
	if m.HookAttributes.URL != "https://smee.io/abc" {
		t.Fatalf("hook url %q", m.HookAttributes.URL)
	}
	if m.RedirectURL != "https://agent.example.com/callback" {
		t.Fatalf("redirect url %q", m.RedirectURL)
	}
}

func TestManifestDefaultWebhookURL(t *testing.T) {
	m := buildManifest(policy.Manifest{}, "n", "org-admin", "https://broker.example.com", "https://agent.example.com", "")
	if want := "https://broker.example.com/v1/webhooks/github"; m.HookAttributes.URL != want {
		t.Fatalf("hook url %q, want %q", m.HookAttributes.URL, want)
	}
}
