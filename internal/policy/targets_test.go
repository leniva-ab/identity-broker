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
      ref: refs/heads/main
      job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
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
    job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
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
    job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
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
		{"another workflow", "org-config-apply.yml@refs/heads/main\"\n      environment", "other.yml@refs/heads/main\"\n      environment", "job_workflow_ref must be leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"},
		{"no workflow pin", "      job_workflow_ref: \"leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main\"\n", "", "job_workflow_ref must be"},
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
	t.Run("owner without enterprise", func(t *testing.T) {
		dir := withInstaller(t)
		edit(t, dir, "owner.yaml", "enterprise: example-enterprise\n", "")
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "enterprise") {
			t.Fatalf("got %v", err)
		}
	})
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
	orgConfig := RepoRef{ID: 2000001, Name: "org-config"}
	id := int64(2000001)
	bundle := &Bundle{
		Owner: Owner{TrustedWorkflowRepositories: []RepoRef{policyRepo, orgConfig}},
		Policies: map[string]RolePolicy{
			"listed":   {Rules: []Rule{{Targets: Targets{Kind: TargetListed, Repositories: []RepoRef{a, b2}}}, {Targets: Targets{Kind: TargetListed, Repositories: []RepoRef{b2}}}}},
			"same":     {Rules: []Rule{{Match: Match{RepositoryID: &id}, Targets: Targets{Kind: TargetSameRepository}}}},
			"noid":     {Rules: []Rule{{Targets: Targets{Kind: TargetSameRepository}}}},
			"owner":    {Rules: []Rule{{Targets: Targets{Kind: TargetOwnerRepos}}}},
			"empty":    {Rules: []Rule{{Targets: Targets{Kind: TargetEmptyRepository}}}},
			"entrprse": {Rules: []Rule{{Targets: Targets{Kind: TargetEnterprise}}}},
		},
	}
	control := []int64{policyRepo.ID, orgConfig.ID}
	listing := []RepoRef{a, b2, c, policyRepo, orgConfig}
	cases := []struct {
		name, role string
		listing    []RepoRef
		have       bool
		want       []RepoRef
		dropped    []int64
	}{
		{"listed with listing", "listed", listing, true, []RepoRef{a, b2}, nil},
		{"listed uses the current name", "listed", []RepoRef{{ID: 11, Name: "a-renamed"}, b2}, true, []RepoRef{{ID: 11, Name: "a-renamed"}, b2}, nil},
		{"listed drops an ID the listing lacks", "listed", []RepoRef{b2}, true, []RepoRef{b2}, []int64{11}},
		{"listed without listing uses bundle names", "listed", nil, false, []RepoRef{a, b2}, nil},
		{"same may name a control repository", "same", listing, true, []RepoRef{orgConfig}, nil},
		{"same without a name is dropped", "same", nil, false, []RepoRef{orgConfig}, nil},
		{"noid", "noid", listing, true, nil, nil},
		{"owner minus control", "owner", listing, true, []RepoRef{a, b2, c}, nil},
		{"owner without listing", "owner", nil, false, nil, nil},
		{"empty", "empty", listing, true, nil, nil},
		{"enterprise", "entrprse", listing, true, nil, nil},
		{"absent role", "absent", listing, true, nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, dropped := InstallTargets(bundle, tc.role, tc.listing, tc.have, control)
			if !reflect.DeepEqual(got, tc.want) || !reflect.DeepEqual(dropped, tc.dropped) {
				t.Fatalf("got %v dropped %v, want %v dropped %v", got, dropped, tc.want, tc.dropped)
			}
		})
	}
	t.Run("an unnamed explicit ID is dropped", func(t *testing.T) {
		other := int64(99)
		b := &Bundle{Policies: map[string]RolePolicy{"r": {Rules: []Rule{{Match: Match{RepositoryID: &other}, Targets: Targets{Kind: TargetSameRepository}}}}}}
		got, dropped := InstallTargets(b, "r", nil, false, nil)
		if got != nil || !reflect.DeepEqual(dropped, []int64{99}) {
			t.Fatalf("got %v dropped %v", got, dropped)
		}
	})
}

func TestControlIDs(t *testing.T) {
	b := &Bundle{Owner: Owner{ControlRepositoryIDs: []int64{5, 6}}}
	if got := ControlIDs(b, 6); !reflect.DeepEqual(got, []int64{5, 6}) {
		t.Fatalf("%v", got)
	}
	if got := ControlIDs(b, 7); !reflect.DeepEqual(got, []int64{5, 6, 7}) {
		t.Fatalf("%v", got)
	}
}

func TestLoadControlRepositoryIDs(t *testing.T) {
	b, err := LoadDir(validDir)
	if err != nil || !reflect.DeepEqual(b.Owner.ControlRepositoryIDs, []int64{2000001}) {
		t.Fatalf("%v %v", b, err)
	}
	for _, bad := range []string{"[0]", "[5, 5]", "[-1]"} {
		dir := copyDir(t, validDir)
		edit(t, dir, "owner.yaml", "control_repository_ids: [2000001]", "control_repository_ids: "+bad)
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "control_repository_ids") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestInstallerRulePinning(t *testing.T) {
	cases := []struct{ name, old, repl, want string }{
		{"repository_id", "      repository_id: 2000001\n", "", "repository_id is required"},
		{"ref", "      ref: refs/heads/main\n", "      ref: refs/heads/dev\n", "ref must be refs/heads/main"},
		{"no ref", "      ref: refs/heads/main\n", "", "ref must be refs/heads/main"},
		{"protected_ref", "      environment: org-apply\n", "      environment: org-apply\n      protected_ref: false\n", "protected_ref must not be false"},
		{"environment", "      environment: org-apply\n", "", "environment is required"},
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
}

func TestRolesJSONIncludesInstaller(t *testing.T) {
	b, err := LoadDir(withInstaller(t))
	if err != nil {
		t.Fatal(err)
	}
	data, err := RolesJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, `"role": "installer"`) || !strings.Contains(s, `"app_name": "leniva-ab-installer"`) ||
		!strings.Contains(s, "enterprise_organization_installations") || strings.Index(s, `"role": "governance"`) > strings.Index(s, `"role": "installer"`) {
		t.Fatalf("roles.json:\n%s", s)
	}
	plain, _ := LoadDir(validDir)
	if d, _ := RolesJSON(plain); strings.Contains(string(d), "installer") {
		t.Fatal("a bundle without an installer policy must not list it")
	}
}
