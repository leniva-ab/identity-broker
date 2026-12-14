package exchange_test

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	installerAppID  = int64(200)
	installerInstID = int64(9200)
	enterpriseSlug  = "example-enterprise"
)

const installerPolicy = `apiVersion: ibroker.policy/v1
kind: RolePolicy
role: installer
rules:
  - name: apply
    match:
      repository_id: 2000001
      ref: refs/heads/main
      job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
      environment: org-config
    targets: enterprise
    permissions:
      enterprise_organization_installations: read
      enterprise_organization_installation_repositories: write
`

const installerCases = `- name: apply
  rule: apply
  claims:
    repository_id: 2000001
    ref: refs/heads/main
    ref_protected: true
    job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
    event_name: push
    environment: org-config
    runner_environment: github-hosted
  request: { permissions: { enterprise_organization_installation_repositories: write } }
  expect: allow
- name: other repository
  rule: apply
  claims:
    repository_id: 3000001
    ref: refs/heads/main
    ref_protected: true
    job_workflow_ref: "leniva-ab/shared-workflows/.github/workflows/org-config-apply.yml@refs/heads/main"
    event_name: push
    environment: org-config
    runner_environment: github-hosted
  request: { permissions: { enterprise_organization_installation_repositories: write } }
  expect: deny
  reason: NO_MATCHING_RULE
  matcher: repository_id
`

// withInstaller adds an installer policy and its enterprise installation to the fixture.
func (f *fx) withInstaller(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("../policy/testdata/valid")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policies", "installer.yaml"), []byte(installerPolicy), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tests", "installer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tests", "installer", "cases.yaml"), []byte(installerCases), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := policy.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	b.SHA256 = f.bundle.SHA256
	f.bundle = b

	ctx := context.Background()
	priv := appKey(t, 5)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	ref := config.KeyRef(ownerID, "installer")
	f.kc.Create(ref)
	if err := f.kc.Import(ctx, ref, der); err != nil {
		t.Fatal(err)
	}
	f.gh.TrustAppKey(installerAppID, &priv.PublicKey)
	f.gh.AddEnterpriseInstallation(installerAppID, installerInstID, enterpriseSlug)
	f.keyRefs[installerAppID] = ref
	if err := f.st.PutRegistration(ctx, core.Registration{
		OwnerID: ownerID, Role: "installer", AppID: installerAppID, KeyRef: ref, Status: "registered",
	}); err != nil {
		t.Fatal(err)
	}
	f.build()
}

func TestInstallerMintEnterpriseInstallation(t *testing.T) {
	f := newFx(t)
	f.withInstaller(t)
	want := core.Permissions{
		"enterprise_organization_installations":             "read",
		"enterprise_organization_installation_repositories": "write",
	}
	res, be, _ := f.exch("installer", nil, core.TokenRequest{Permissions: want})
	if be != nil {
		t.Fatalf("installer: %v", be)
	}
	if !permsEqual(res.Permissions, want) || len(res.Repositories) != 0 {
		t.Fatalf("result: %+v", res)
	}
	ids, perms := f.gh.LastMint()
	if len(ids) != 0 || !permsEqual(perms, want) {
		t.Fatalf("mint: ids %v perms %v", ids, perms)
	}
	if f.mintRequests() != 0 {
		t.Fatal("installer minted a repository-scoped token")
	}
	wantPath := "/app/installations/" + strconv.FormatInt(installerInstID, 10) + "/access_tokens"
	minted := 0
	for _, r := range f.gh.Requests() {
		if r.Method == "POST" && strings.HasSuffix(r.Path, "/access_tokens") {
			minted++
			if r.Path != wantPath {
				t.Fatalf("mint on %s, want %s", r.Path, wantPath)
			}
		}
	}
	if minted != 1 {
		t.Fatalf("mint requests: %d", minted)
	}
	recs := f.au.Records()
	rec := recs[len(recs)-1]
	if rec.Kind != "token" || rec.Role != "installer" || rec.OwnerID != ownerID || len(rec.RepositoryIDs) != 0 || !permsEqual(rec.Permissions, want) {
		t.Fatalf("audit record: %+v", rec)
	}

	// With no request, the rule's permissions apply.
	res, be, _ = f.exch("installer", nil, core.TokenRequest{})
	if be != nil || !permsEqual(res.Permissions, want) {
		t.Fatalf("default permissions: %v %+v", be, res)
	}
}

func TestInstallerRefusesRepositoryPermissions(t *testing.T) {
	f := newFx(t)
	f.withInstaller(t)
	for name, req := range map[string]core.TokenRequest{
		"repository permission": {Permissions: core.Permissions{"contents": "write"}},
		"mixed":                 {Permissions: core.Permissions{"enterprise_organization_installation_repositories": "write", "administration": "write"}},
		"above the rule":        {Permissions: core.Permissions{"enterprise_organization_installations": "write"}},
		"repositories":          {Repositories: []string{"service-a"}, Permissions: core.Permissions{"enterprise_organization_installation_repositories": "write"}},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(f.gh.IssuedTokens())
			_, be, _ := f.exch("installer", nil, req)
			if be == nil || be.Reason != core.ReasonScopeExceedsPolicy || be.Status != 403 {
				t.Fatalf("got %v", be)
			}
			if len(f.gh.IssuedTokens()) != before {
				t.Fatal("a token was minted")
			}
		})
	}
}

func TestInstallerDeniedWithoutEnterprise(t *testing.T) {
	f := newFx(t)
	f.withInstaller(t)
	f.bundle.Owner.Enterprise = ""
	f.build()
	before := len(f.gh.IssuedTokens())
	_, be, _ := f.exch("installer", nil, core.TokenRequest{})
	if be == nil || be.Reason != core.ReasonNoMatchingRule || be.Matcher != "enterprise" {
		t.Fatalf("got %v", be)
	}
	if len(f.gh.IssuedTokens()) != before {
		t.Fatal("a token was minted")
	}
}

func TestInstallerDeniedWithoutEnterpriseInstallation(t *testing.T) {
	f := newFx(t)
	f.withInstaller(t)
	f.bundle.Owner.Enterprise = "other-enterprise"
	f.build()
	_, be, _ := f.exch("installer", nil, core.TokenRequest{})
	if be == nil || be.Status != 400 || be.Reason != core.ReasonBadRequest || be.Matcher != "installation" {
		t.Fatalf("got %+v", be)
	}
}

func TestInstallerDeniedOffRule(t *testing.T) {
	f := newFx(t)
	f.withInstaller(t)
	for name, c := range map[string]struct {
		mut     func(map[string]any)
		matcher string
	}{
		"wrong workflow": {func(c map[string]any) {
			c["job_workflow_ref"] = "leniva-ab/shared-workflows/.github/workflows/other.yml@refs/heads/main"
		}, "job_workflow_ref"},
		"other ref":         {func(c map[string]any) { c["ref"] = "refs/heads/feature"; c["ref_protected"] = "false" }, "ref"},
		"protected_ref off": {func(c map[string]any) { c["ref_protected"] = "false" }, "protected_ref"},
		"no environment":    {func(c map[string]any) { delete(c, "environment") }, "environment"},
		"other repository":  {func(c map[string]any) { c["repository_id"] = "3000001" }, "repository_id"},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(f.gh.IssuedTokens())
			_, be, _ := f.exch("installer", c.mut, core.TokenRequest{})
			if be == nil || be.Reason != core.ReasonNoMatchingRule || be.Status != 403 || be.Matcher != c.matcher {
				t.Fatalf("got %+v", be)
			}
			if len(f.gh.IssuedTokens()) != before {
				t.Fatal("a token was minted")
			}
		})
	}
}
