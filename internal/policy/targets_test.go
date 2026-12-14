package policy

import (
	"reflect"
	"strings"
	"testing"
)

const installerPolicyYAML = `apiVersion: ibroker.policy/v1
kind: RolePolicy
role: installer
rules:
  - name: install-apps
    match:
      repository_id: 2000001
      job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-apply.yml@refs/heads/main"
      environment: org-apply
    targets: enterprise
    permissions: { enterprise_organization_installations: write }
`

const installerCasesYAML = `- name: apply from org-config
  rule: install-apps
  claims:
    repository_id: 2000001
    ref: refs/heads/main
    ref_protected: true
    job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-apply.yml@refs/heads/main"
    event_name: workflow_dispatch
    environment: org-apply
    runner_environment: github-hosted
  request: { permissions: { enterprise_organization_installations: write } }
  expect: allow
- name: another repository is denied
  rule: install-apps
  claims:
    repository_id: 3000001
    ref: refs/heads/main
    ref_protected: true
    job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-apply.yml@refs/heads/main"
    event_name: workflow_dispatch
    environment: org-apply
    runner_environment: github-hosted
  request: { permissions: { enterprise_organization_installations: write } }
  expect: deny
  reason: NO_MATCHING_RULE
  matcher: repository_id
`

func withInstaller(t *testing.T) string {
	t.Helper()
	dir := copyDir(t, validDir)
	write(t, dir, "policies/installer.yaml", installerPolicyYAML)
	write(t, dir, "tests/installer/cases.yaml", installerCasesYAML)
	return dir
}

func TestLoadInstallerWithoutManifest(t *testing.T) {
	b, err := LoadDir(withInstaller(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Policies["installer"]; !ok || len(b.Manifests) != 9 {
		t.Fatalf("policies %v manifests %d", b.Policies["installer"], len(b.Manifests))
	}
	for _, r := range b.RunCases(testNow) {
		if !r.Pass {
			t.Errorf("%s/%s: %s", r.Role, r.Name, r.Got)
		}
	}
	if _, err := LoadDir(validDir); err != nil {
		t.Fatalf("a bundle without an installer policy must load: %v", err)
	}
}

func TestLoadInstallerRejects(t *testing.T) {
	cases := []struct {
		name, old, repl, want string
	}{
		{"owner repositories target", "targets: enterprise", "targets: owner-repositories", "enterprise is required"},
		{"permission outside the set", "enterprise_organization_installations: write", "administration: write", "exceeds the installer permission set"},
		{"admin level", "enterprise_organization_installations: write", "enterprise_organization_installations: admin", "exceeds the installer permission set"},
		{"no workflow pin", "      job_workflow_ref: \"leniva-ab/shared-workflows/.github/workflows/org-apply.yml@refs/heads/main\"\n", "", "job_workflow_ref is required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := withInstaller(t)
			edit(t, dir, "policies/installer.yaml", c.old, c.repl)
			if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	t.Run("enterprise target on another role", func(t *testing.T) {
		dir := copyDir(t, validDir)
		edit(t, dir, "policies/org-admin.yaml", "targets: owner-repositories", "targets: enterprise")
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "only allowed for the installer role") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("manifest", func(t *testing.T) {
		dir := withInstaller(t)
		write(t, dir, "apps/installer.yaml", "name: x\n")
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "has no manifest") {
			t.Fatalf("got %v", err)
		}
	})
}

func TestInstallTargetsKinds(t *testing.T) {
	a, b2, c := RepoRef{ID: 11, Name: "a"}, RepoRef{ID: 12, Name: "b"}, RepoRef{ID: 13, Name: "c"}
	policyRepo := RepoRef{ID: 1000001, Name: "identity-broker-policy"}
	id := int64(2000001)
	bundle := &Bundle{
		Owner: Owner{TrustedWorkflowRepositories: []RepoRef{policyRepo, {ID: 2000001, Name: "org-config"}}},
		Policies: map[string]RolePolicy{
			"listed":   {Rules: []Rule{{Targets: Targets{Kind: TargetListed, Repositories: []RepoRef{a, b2}}}, {Targets: Targets{Kind: TargetListed, Repositories: []RepoRef{b2}}}}},
			"same":     {Rules: []Rule{{Match: Match{RepositoryID: &id}, Targets: Targets{Kind: TargetSameRepository}}}},
			"noid":     {Rules: []Rule{{Targets: Targets{Kind: TargetSameRepository}}}},
			"owner":    {Rules: []Rule{{Targets: Targets{Kind: TargetOwnerRepos}}}},
			"empty":    {Rules: []Rule{{Targets: Targets{Kind: TargetEmptyRepository}}}},
			"entrprse": {Rules: []Rule{{Targets: Targets{Kind: TargetEnterprise}}}},
		},
	}
	owner := []RepoRef{a, b2, c, policyRepo}
	cases := []struct {
		role  string
		repos []RepoRef
		want  []RepoRef
	}{
		{"listed", nil, []RepoRef{a, b2}},
		{"same", nil, []RepoRef{{ID: 2000001, Name: "org-config"}}},
		{"noid", nil, nil},
		{"owner", owner, []RepoRef{a, b2, c}},
		{"owner", nil, nil},
		{"empty", owner, nil},
		{"entrprse", owner, nil},
		{"absent", owner, nil},
	}
	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			got := InstallTargets(bundle, tc.role, tc.repos, []int64{policyRepo.ID})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
