package github_test

import (
	"context"
	"slices"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestEnterpriseInstallAndAdd(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.fake.AddInstallation(appID, 11, 7)
	e.fake.AddEnterpriseInstallation(appID, 12, "ent-a")

	if _, err := e.c.FindEnterpriseInstallation(ctx, e.jwt, "other"); err == nil {
		t.Fatal("an enterprise without an installation must not match")
	}
	id, err := e.c.FindEnterpriseInstallation(ctx, e.jwt, "ent-a")
	if err != nil || id != 12 {
		t.Fatalf("installation %d %v", id, err)
	}
	perms := core.Permissions{"enterprise_organization_installations": "write", "enterprise_organization_installation_repositories": "write"}
	tok, err := e.c.MintEnterpriseToken(ctx, e.jwt, id, perms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.MintEnterpriseToken(ctx, e.jwt, id, nil); err == nil {
		t.Fatal("empty permissions must be refused")
	}

	inst, err := e.c.InstallOnOrg(ctx, tok.Value, "ent-a", "acme", "Iv1.x", []string{"a", "b"})
	if err != nil || inst <= 0 {
		t.Fatalf("install %d %v", inst, err)
	}
	if err := e.c.AddRepos(ctx, tok.Value, "ent-a", "acme", inst, []string{"c"}); err != nil {
		t.Fatal(err)
	}
	calls := e.fake.EnterpriseCalls()
	if len(calls) != 2 || calls[0].Selection != "selected" || calls[0].ClientID != "Iv1.x" ||
		!slices.Equal(calls[0].Repositories, []string{"a", "b"}) || calls[1].Method != "PATCH" ||
		calls[1].InstallationID != inst || !slices.Equal(calls[1].Repositories, []string{"c"}) {
		t.Fatalf("calls %+v", calls)
	}
}

func TestEnterpriseCallsSendNothingOnBadInput(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	before := len(e.fake.Requests())
	if _, err := e.c.InstallOnOrg(ctx, "t", "ent", "acme", "Iv1.x", nil); err == nil {
		t.Error("empty repository list")
	}
	if _, err := e.c.InstallOnOrg(ctx, "t", "ent", "acme", "", []string{"a"}); err == nil {
		t.Error("empty client id")
	}
	if _, err := e.c.InstallOnOrg(ctx, "t", "../x", "acme", "Iv1.x", []string{"a"}); err == nil {
		t.Error("path segment in enterprise")
	}
	if _, err := e.c.InstallOnOrg(ctx, "t", "ent", "a/b", "Iv1.x", []string{"a"}); err == nil {
		t.Error("slash in organization")
	}
	if err := e.c.AddRepos(ctx, "t", "ent", "acme", 0, []string{"a"}); err == nil {
		t.Error("zero installation id")
	}
	if err := e.c.AddRepos(ctx, "t", "ent", "acme", 5, nil); err == nil {
		t.Error("empty repository list")
	}
	if _, err := e.c.FindEnterpriseInstallation(ctx, e.jwt, "a/b"); err == nil {
		t.Error("slash in enterprise")
	}
	if n := len(e.fake.Requests()); n != before {
		t.Fatalf("%d requests were sent", n-before)
	}
}

func TestEnterpriseCallNeedsEnterpriseToken(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.fake.AddInstallation(appID, 11, 7)
	tok, err := e.c.MintEnterpriseToken(ctx, e.jwt, 11, core.Permissions{"enterprise_organization_installations": "write"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.InstallOnOrg(ctx, tok.Value, "ent", "acme", "Iv1.x", []string{"a"}); err == nil {
		t.Fatal("a token of an organization installation must not install")
	}
	if n := len(e.fake.EnterpriseCalls()); n != 0 {
		t.Fatalf("%d calls recorded", n)
	}
}

func TestAccessibleRepos(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.fake.AddEnterpriseInstallation(appID, 12, "ent-a")
	var want []core.Repo
	for i := range 130 {
		want = append(want, core.Repo{ID: int64(100 + i), Name: "r" + string(rune('a'+i%26)) + string(rune('a'+i/26))})
	}
	e.fake.SetAccessibleRepos("ent-a", "acme", want)
	tok, err := e.c.MintEnterpriseToken(ctx, e.jwt, 12, core.Permissions{"enterprise_organization_installations": "write"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.c.AccessibleRepos(ctx, tok.Value, "ent-a", "acme")
	if err != nil || len(got) != 130 || got[129].ID != 229 || got[0].Name != want[0].Name {
		t.Fatalf("%d repos, %v", len(got), err)
	}
	if got, err := e.c.AccessibleRepos(ctx, tok.Value, "ent-a", "empty"); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("empty listing %v %v", got, err)
	}
	if _, err := e.c.AccessibleRepos(ctx, tok.Value, "ent-a", "a/b"); err == nil {
		t.Fatal("slash in organization")
	}
}
