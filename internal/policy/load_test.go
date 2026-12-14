package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const validDir = "testdata/valid"

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func edit(t *testing.T, dir, rel, old, repl string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), old) {
		t.Fatalf("%s does not contain %q", rel, old)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), old, repl, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadValid(t *testing.T) {
	b, err := LoadDir(validDir)
	if err != nil {
		t.Fatal(err)
	}
	if b.Owner.Login != "leniva-ab" || b.Owner.OwnerID != 9000001 || len(b.Owner.TrustedWorkflowRepositories) != 3 {
		t.Fatalf("owner: %+v", b.Owner)
	}
	if a := b.Owner.OnboardingAgent; a == nil || a.URL != "https://agent.example.test" ||
		a.Identity.GCPServiceAccount != "agent@p.iam.gserviceaccount.com" || a.Identity.AWSRoleARN != "" {
		t.Fatalf("onboarding agent: %+v", b.Owner.OnboardingAgent)
	}
	if c := b.Owner.Custody; c == nil || c.GCPKeyRing != "projects/p/locations/europe-north1/keyRings/ibroker" {
		t.Fatalf("custody: %+v", b.Owner.Custody)
	}
	if b.Owner.Enterprise != "example-enterprise" {
		t.Fatalf("enterprise: %q", b.Owner.Enterprise)
	}
	if len(b.Policies) != 9 || len(b.Manifests) != 9 || len(b.Cases) != 9 {
		t.Fatalf("policies=%d manifests=%d cases=%d", len(b.Policies), len(b.Manifests), len(b.Cases))
	}
	seed := b.Policies["org-admin"].Rules[1]
	if seed.Targets.Kind != TargetEmptyRepository || *seed.Match.RepositoryID != 2000001 {
		t.Fatalf("seed rule: %+v", seed)
	}
	if got := b.Policies["pr-author"].Rules[0].Targets; got.Kind != TargetListed || got.Repositories[0].ID != 2000002 {
		t.Fatalf("listed targets: %+v", got)
	}
	if len(b.Policies["deploy-gate"].Freezes) != 1 {
		t.Fatal("freeze not loaded")
	}
	if c := b.Cases["release"][0]; c.Rule != "release-from-main" || c.Expect != "allow" || c.Request.Permissions["contents"] != "write" {
		t.Fatalf("case: %+v", c)
	}
	if len(b.SHA256) != 64 {
		t.Fatalf("sha: %q", b.SHA256)
	}

	again, err := LoadDir(validDir)
	if err != nil || again.SHA256 != b.SHA256 {
		t.Fatalf("hash not deterministic: %v", err)
	}
	dir := copyDir(t, validDir)
	edit(t, dir, "policies/reader.yaml", "metadata: read", "metadata: read ")
	changed, err := LoadDir(dir)
	if err != nil || changed.SHA256 == b.SHA256 {
		t.Fatalf("hash must change with content: %v", err)
	}
}

func TestLoadOwnerRegistrationOptional(t *testing.T) {
	dir := copyDir(t, validDir)
	write(t, dir, "owner.yaml", "apiVersion: ibroker.policy/v1\nkind: Owner\nowner_id: 9000001\nlogin: leniva-ab\n"+
		"trusted_workflow_repositories:\n  - { id: 1000001, name: identity-broker-policy }\n  - { id: 1000002, name: shared-workflows }\n  - { id: 1000003, name: repo-templates }\n")
	b, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if b.Owner.OnboardingAgent != nil || b.Owner.Custody != nil || b.Owner.Enterprise != "" {
		t.Fatalf("owner: %+v", b.Owner)
	}
}

func TestLoadOwnerRegistrationVariants(t *testing.T) {
	for name, repl := range map[string][2]string{
		"local http agent":   {"url: https://agent.example.test", "url: http://127.0.0.1:8080"},
		"localhost agent":    {"url: https://agent.example.test", "url: http://localhost"},
		"aws agent identity": {"gcp_service_account: agent@p.iam.gserviceaccount.com", "aws_role_arn: arn:aws:iam::123456789012:role/ibroker-agent"},
		"aws custody":        {"gcp_key_ring: projects/p/locations/europe-north1/keyRings/ibroker", "aws_region: eu-north-1\n  aws_account: \"123456789012\""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := copyDir(t, validDir)
			edit(t, dir, "owner.yaml", repl[0], repl[1])
			if _, err := LoadDir(dir); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLoadOptionalDepsMerge(t *testing.T) {
	dir := copyDir(t, validDir)
	for _, p := range []string{"policies/deps-merge.yaml", "tests/deps-merge/cases.yaml"} {
		if err := os.Remove(filepath.Join(dir, p)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadDir(dir); err != nil {
		t.Fatalf("deps-merge policy is optional: %v", err)
	}
}

func TestLoadRejects(t *testing.T) {
	const sw = "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main"
	tests := []struct {
		name string
		mut  func(t *testing.T, dir string)
		want string
	}{
		{"agent url not https", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "url: https://agent.example.test", "url: http://example.com")
		}, "onboarding_agent.url"},
		{"agent url localhost lookalike", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "url: https://agent.example.test", "url: http://localhost.evil.test")
		}, "onboarding_agent.url"},
		{"agent with two identities", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "gcp_service_account: agent@p.iam.gserviceaccount.com",
				"gcp_service_account: agent@p.iam.gserviceaccount.com\n    aws_role_arn: arn:aws:iam::123456789012:role/a")
		}, "onboarding_agent.identity"},
		{"agent with no identity", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "gcp_service_account: agent@p.iam.gserviceaccount.com", "{}")
		}, "onboarding_agent.identity"},
		{"custody with gcp and aws", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "gcp_key_ring: projects/p/locations/europe-north1/keyRings/ibroker",
				"gcp_key_ring: projects/p/locations/europe-north1/keyRings/ibroker\n  aws_region: eu-north-1\n  aws_account: \"123456789012\"")
		}, "custody"},
		{"custody empty", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "gcp_key_ring: projects/p/locations/europe-north1/keyRings/ibroker", "{}")
		}, "custody"},
		{"custody malformed key ring", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "projects/p/locations/europe-north1/keyRings/ibroker", "keyRings/ibroker")
		}, "custody.gcp_key_ring"},
		{"custody aws without account", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "gcp_key_ring: projects/p/locations/europe-north1/keyRings/ibroker", "aws_region: eu-north-1")
		}, "custody"},
		{"enterprise not a slug", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "enterprise: example-enterprise", "enterprise: Example Enterprise")
		}, "enterprise"},
		{"unknown policy apiVersion", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "ibroker.policy/v1", "ibroker.policy/v2")
		}, "apiVersion"},
		{"unknown owner apiVersion", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "ibroker.policy/v1", "ibroker.policy/v0")
		}, "apiVersion"},
		{"wrong kind", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "kind: RolePolicy", "kind: Owner")
		}, "kind"},
		{"unknown field in policy", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "targets: same-repository", "targets: same-repository\n    bogus: 1")
		}, "bogus"},
		{"unknown field in match", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "ref: refs/heads/main\n      environment", "ref: refs/heads/main\n      branch: x\n      environment")
		}, "branch"},
		{"unknown field in targets entry", func(t *testing.T, d string) {
			edit(t, d, "policies/pr-author.yaml", "name: platform-app }", "name: platform-app, extra: 1 }")
		}, "extra"},
		{"unknown field in manifest", func(t *testing.T, d string) {
			edit(t, d, "apps/release.yaml", "public: false", "public: false\nbogus: 1")
		}, "bogus"},
		{"unknown field in case", func(t *testing.T, d string) {
			edit(t, d, "tests/release/cases.yaml", "  expect: allow", "  expect: allow\n  bogus: 1")
		}, "bogus"},
		{"two yaml documents", func(t *testing.T, d string) {
			edit(t, d, "owner.yaml", "login: leniva-ab", "login: leniva-ab\n---\nlogin: other")
		}, "document"},
		{"rule permissions exceed manifest", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "permissions: { contents: write }", "permissions: { contents: write, administration: write }")
		}, "exceed"},
		{"rule level above manifest level", func(t *testing.T, d string) {
			edit(t, d, "apps/reader.yaml", "contents: read", "contents: read")
			edit(t, d, "policies/reader.yaml", "contents: read", "contents: write")
		}, "exceed"},
		{"unknown permission level", func(t *testing.T, d string) {
			edit(t, d, "policies/reader.yaml", "contents: read", "contents: owner")
		}, "level"},
		{"public manifest", func(t *testing.T, d string) {
			edit(t, d, "apps/release.yaml", "public: false", "public: true")
		}, "public"},
		{"webhook active on release", func(t *testing.T, d string) {
			edit(t, d, "apps/release.yaml", "active: false", "active: true")
		}, "webhook"},
		{"webhook active on reader", func(t *testing.T, d string) {
			edit(t, d, "apps/reader.yaml", "active: false", "active: true")
		}, "webhook"},
		{"default event GitHub always delivers", func(t *testing.T, d string) {
			edit(t, d, "apps/org-admin.yaml", "default_events: [repository_ruleset]", "default_events: [repository_ruleset, installation_repositories]")
		}, "installation_repositories"},
		{"installation as default event", func(t *testing.T, d string) {
			edit(t, d, "apps/org-admin.yaml", "default_events: [repository_ruleset]", "default_events: [installation]")
		}, "installation"},
		{"missing manifest", func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, "apps/reporter.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "manifest"},
		{"missing mandatory policy", func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, "policies/reporter.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "reporter"},
		{"unknown role file", func(t *testing.T, d string) {
			write(t, d, "policies/janitor.yaml", "apiVersion: ibroker.policy/v1\nkind: RolePolicy\nrole: janitor\nrules: []\n")
		}, "janitor"},
		{"role field differs from file name", func(t *testing.T, d string) {
			edit(t, d, "policies/reader.yaml", "role: reader", "role: release")
		}, "role"},
		{"A-31 untrusted workflow repository", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main",
				"leniva-ab/evil-workflows/.github/workflows/release-tag.yml@refs/heads/main")
		}, "trusted"},
		{"workflow of another owner", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main",
				"other-org/shared-workflows/.github/workflows/release-tag.yml@refs/heads/main")
		}, "trusted"},
		{"workflow not at main", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", sw, "leniva-ab/shared-workflows/.github/workflows/release-tag.yml@refs/heads/dev")
		}, "refs/heads/main"},
		{"workflow outside .github/workflows", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", sw, "leniva-ab/shared-workflows/scripts/release-tag.yml@refs/heads/main")
		}, "workflows"},
		{"job_workflow_ref missing for release", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "      job_workflow_ref: \""+sw+"\"\n      ref: refs/heads/main\n", "      ref: refs/heads/main\n")
		}, "job_workflow_ref"},
		{"job_workflow_ref on in-broker role", func(t *testing.T, d string) {
			edit(t, d, "policies/deps-approve.yaml", "    targets:", "    match: { job_workflow_ref: \""+sw+"\" }\n    targets:")
		}, "in-broker"},
		{"deploy-gate rejects protected_ref", func(t *testing.T, d string) {
			edit(t, d, "policies/deploy-gate.yaml", "    match:\n      ref:", "    match:\n      protected_ref: true\n      ref:")
		}, "in-broker"},
		{"deploy-gate bad ref glob", func(t *testing.T, d string) {
			edit(t, d, "policies/deploy-gate.yaml", "refs/tags/v*", "refs/tags/v[0-9]")
		}, "ref"},
		{"deps-approve rejects ref", func(t *testing.T, d string) {
			edit(t, d, "policies/deps-approve.yaml", "    targets:", "    match: { ref: refs/heads/main }\n    targets:")
		}, "in-broker"},
		{"environments on non deploy-gate role", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "targets: same-repository", "targets: same-repository\n    environments: [production]")
		}, "environments"},
		{"freezes on non deploy-gate role", func(t *testing.T, d string) {
			edit(t, d, "policies/reader.yaml", "rules:", "freezes:\n  - { from: 2026-01-01T00:00:00Z, to: 2026-01-02T00:00:00Z, reason: x }\nrules:")
		}, "freezes"},
		{"freeze ends before it starts", func(t *testing.T, d string) {
			edit(t, d, "policies/deploy-gate.yaml", "to: 2026-12-27T00:00:00Z", "to: 2026-12-20T00:00:00Z")
		}, "freeze"},
		{"unknown targets kind", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "targets: same-repository\n    permissions: { contents: write }\n  - name: release-from-tag", "targets: everything\n    permissions: { contents: write }\n  - name: release-from-tag")
		}, "targets"},
		{"missing targets", func(t *testing.T, d string) {
			edit(t, d, "policies/reader.yaml", "    targets: owner-repositories\n", "")
		}, "targets"},
		{"empty listed targets", func(t *testing.T, d string) {
			edit(t, d, "policies/pr-author.yaml", "    targets:\n      - { id: 2000002, name: platform-app }\n", "    targets: []\n")
		}, "targets"},
		{"duplicate rule name", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "release-from-tag", "release-from-main")
		}, "duplicate"},
		{"rule without permissions", func(t *testing.T, d string) {
			edit(t, d, "policies/reader.yaml", "    permissions: { contents: read, metadata: read }\n", "")
		}, "permissions"},
		{"unsupported glob syntax in ref", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "refs/tags/v*", "refs/tags/v[0-9]")
		}, "ref"},
		{"ref outside refs/", func(t *testing.T, d string) {
			edit(t, d, "policies/release.yaml", "ref: refs/heads/main\n      environment", "ref: main\n      environment")
		}, "ref"},
		{"missing deny case", func(t *testing.T, d string) {
			write(t, d, "tests/reader/cases.yaml", "- name: only allow\n  rule: read-owner-repositories\n  expect: allow\n  request: { repositories: [x], permissions: { contents: read } }\n")
		}, "deny"},
		{"missing allow case", func(t *testing.T, d string) {
			write(t, d, "tests/reader/cases.yaml", "- name: only deny\n  rule: read-owner-repositories\n  expect: deny\n  reason: NO_MATCHING_RULE\n  request: { repositories: [x], permissions: { contents: read } }\n")
		}, "allow"},
		{"case for unknown rule", func(t *testing.T, d string) {
			edit(t, d, "tests/reader/cases.yaml", "rule: read-owner-repositories", "rule: ghost")
		}, "ghost"},
		{"bad expect value", func(t *testing.T, d string) {
			edit(t, d, "tests/reader/cases.yaml", "expect: allow", "expect: maybe")
		}, "expect"},
		{"cases for unknown role", func(t *testing.T, d string) {
			write(t, d, "tests/janitor/cases.yaml", "[]\n")
		}, "janitor"},
		{"missing owner", func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, "owner.yaml")); err != nil {
				t.Fatal(err)
			}
		}, "owner"},
		{"no trusted workflow repositories", func(t *testing.T, d string) {
			write(t, d, "owner.yaml", "apiVersion: ibroker.policy/v1\nkind: Owner\nowner_id: 1\nlogin: leniva-ab\ntrusted_workflow_repositories: []\n")
		}, "trusted"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := copyDir(t, validDir)
			tt.mut(t, dir)
			_, err := LoadDir(dir)
			if err == nil {
				t.Fatal("LoadDir accepted a bad fixture")
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tt.want)) {
				t.Fatalf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}
