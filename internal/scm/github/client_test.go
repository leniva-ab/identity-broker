package github_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	custody "github.com/leniva-ab/identity-broker/internal/custody/fake"
	"github.com/leniva-ab/identity-broker/internal/scm/github"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
)

const (
	appID   = 99
	testSHA = "0123456789abcdef0123456789abcdef01234567"
)

var _ core.SCM = (*github.Client)(nil)

type env struct {
	fake *fakegh.Server
	c    *github.Client
	jwt  string
}

func setup(t *testing.T) env {
	t.Helper()
	fake := fakegh.New(t)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	kc := custody.New()
	kc.Create("k")
	if err := kc.Import(context.Background(), "k", der); err != nil {
		t.Fatal(err)
	}
	fake.TrustAppKey(appID, &priv.PublicKey)
	jwt, err := core.BuildAppJWT(context.Background(), kc, "k", appID, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return env{fake, github.New(fake.URL, http.DefaultClient), jwt}
}

// instToken mints a real installation token through the adapter.
func (e env) instToken(t *testing.T) string {
	t.Helper()
	e.fake.AddInstallation(appID, 1, 10)
	e.fake.AddRepo(1, core.Repo{ID: 1, OwnerID: 10, Name: "r", FullName: "o/r"})
	tok, err := e.c.MintToken(context.Background(), e.jwt, 1, []int64{1}, core.Permissions{"contents": "read"})
	if err != nil {
		t.Fatal(err)
	}
	return tok.Value
}

func TestHeaders(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		fmt.Fprint(w, `{"total_count":0,"check_runs":[]}`)
	}))
	defer srv.Close()
	c := github.New(srv.URL, srv.Client())
	if _, err := c.CheckRuns(context.Background(), "tkn", "o/r", testSHA); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"Accept": "application/vnd.github+json", "X-Github-Api-Version": "2022-11-28", "Authorization": "Bearer tkn",
	} {
		if got.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, got.Get(k), v)
		}
	}
}

func TestFindInstallation(t *testing.T) {
	e := setup(t)
	for i := int64(1); i <= 250; i++ {
		e.fake.AddInstallation(appID, 1000+i, 5000+i)
	}
	id, err := e.c.FindInstallation(context.Background(), e.jwt, 5250)
	if err != nil || id != 1250 {
		t.Fatalf("id=%d err=%v", id, err)
	}
	_, err = e.c.FindInstallation(context.Background(), e.jwt, 4)
	var be *core.BrokerError
	if !errors.As(err, &be) || be.Status != 403 || be.Reason != core.ReasonOwnerNotTrusted {
		t.Fatalf("err = %v", err)
	}
}

func TestFindInstallationRefusesOffHostNextLink(t *testing.T) {
	var other atomic.Int64
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.Add(1)
		fmt.Fprint(w, `[]`)
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", `<`+evil.URL+`/app/installations?page=2>; rel="next"`)
		fmt.Fprint(w, `[{"id":1,"account":{"id":2}}]`)
	}))
	defer srv.Close()
	c := github.New(srv.URL, srv.Client())
	if _, err := c.FindInstallation(context.Background(), "jwt", 99); err == nil {
		t.Fatal("want error")
	}
	if other.Load() != 0 {
		t.Fatal("followed off-host link")
	}
}

func TestInstallationReposMetadataOnlyAndRevoked(t *testing.T) {
	e := setup(t)
	e.fake.AddInstallation(appID, 7, 10)
	for i := int64(1); i <= 130; i++ {
		e.fake.AddRepo(7, core.Repo{ID: i, OwnerID: 10, Name: fmt.Sprintf("r%d", i), FullName: fmt.Sprintf("o/r%d", i)})
	}
	repos, err := e.c.InstallationRepos(context.Background(), e.jwt, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(repos) != 130 || repos[0].OwnerID != 10 || repos[0].FullName != "o/r1" || repos[0].Name != "r1" {
		t.Fatalf("repos = %d %+v", len(repos), repos[0])
	}
	ids, perms := e.fake.LastMint()
	if ids != nil || !reflect.DeepEqual(perms, core.Permissions{"metadata": "read"}) {
		t.Fatalf("mint = %v %v", ids, perms)
	}
	for _, tok := range e.fake.IssuedTokens() {
		if e.fake.TokenValid(tok) {
			t.Fatal("metadata token not revoked")
		}
	}
}

func TestInstallationReposRevokesOnError(t *testing.T) {
	e := setup(t)
	e.fake.AddInstallation(appID, 7, 10)
	e.fake.FailNext("/installation/repositories", 500)
	if _, err := e.c.InstallationRepos(context.Background(), e.jwt, 7); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	toks := e.fake.IssuedTokens()
	if len(toks) != 1 || e.fake.TokenValid(toks[0]) {
		t.Fatal("token not revoked after error")
	}
}

func TestMintTokenRequestShape(t *testing.T) {
	e := setup(t)
	e.fake.AddInstallation(appID, 7, 10)
	e.fake.AddRepo(7, core.Repo{ID: 3, OwnerID: 10, Name: "a", FullName: "o/a"})
	e.fake.AddRepo(7, core.Repo{ID: 4, OwnerID: 10, Name: "b", FullName: "o/b"})
	want := core.Permissions{"contents": "write", "pull_requests": "read"}
	tok, err := e.c.MintToken(context.Background(), e.jwt, 7, []int64{3, 4}, want)
	if err != nil {
		t.Fatal(err)
	}
	if !e.fake.TokenValid(tok.Value) || !tok.ExpiresAt.After(time.Now()) {
		t.Fatalf("token %+v", tok)
	}
	ids, perms := e.fake.LastMint()
	if !reflect.DeepEqual(ids, []int64{3, 4}) || !reflect.DeepEqual(perms, want) {
		t.Fatalf("mint = %v %v", ids, perms)
	}
	var body map[string]any
	for _, r := range e.fake.Requests() {
		if r.Method == "POST" {
			body, _ = r.Body.(map[string]any)
		}
	}
	if len(body) != 2 || body["repository_ids"] == nil || body["permissions"] == nil {
		t.Fatalf("body = %v", body)
	}
}

func TestMintTokenRefusesEmptyRepoList(t *testing.T) {
	e := setup(t)
	e.fake.AddInstallation(appID, 7, 10)
	if _, err := e.c.MintToken(context.Background(), e.jwt, 7, nil, core.Permissions{"contents": "read"}); err == nil {
		t.Fatal("want error")
	}
	if len(e.fake.Requests()) != 0 {
		t.Fatal("request sent")
	}
}

func TestMintTokenRefusesEmptyPermissions(t *testing.T) {
	e := setup(t)
	e.fake.AddInstallation(appID, 7, 10)
	e.fake.AddRepo(7, core.Repo{ID: 3, OwnerID: 10, Name: "a", FullName: "o/a"})
	for _, p := range []core.Permissions{nil, {}} {
		if _, err := e.c.MintToken(context.Background(), e.jwt, 7, []int64{3}, p); err == nil {
			t.Fatalf("accepted %v", p)
		}
	}
	if len(e.fake.Requests()) != 0 {
		t.Fatal("request sent")
	}
}

func TestInvalidIDsAndNamesSendNothing(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	before := len(e.fake.Requests())
	ctx := context.Background()
	sha := strings.Repeat("a", 40)
	var errs []error
	add := func(err error) { errs = append(errs, err) }
	_, err := e.c.MintToken(ctx, e.jwt, 0, []int64{1}, core.Permissions{"contents": "read"})
	add(err)
	_, err = e.c.MintToken(ctx, e.jwt, -1, []int64{1}, core.Permissions{"contents": "read"})
	add(err)
	_, err = e.c.InstallationRepos(ctx, e.jwt, 0)
	add(err)
	for _, n := range []int{0, -3} {
		_, err = e.c.GetPullRequest(ctx, tok, "o/r", n)
		add(err)
		_, err = e.c.ListPRFiles(ctx, tok, "o/r", n)
		add(err)
		_, err = e.c.ListPRCommits(ctx, tok, "o/r", n)
		add(err)
		add(e.c.Approve(ctx, tok, "o/r", n, sha))
	}
	for _, repo := range []string{"", "o", "o/", "/r", "../r", "o/..", "./r", "o/.", "o/r/x", "o/r\x00", "o\n/r"} {
		_, err = e.c.GetPullRequest(ctx, tok, repo, 1)
		add(err)
	}
	_, err = e.c.GetOrgRuleset(ctx, tok, "..", 1)
	add(err)
	_, err = e.c.GetOrgRuleset(ctx, tok, "a/b", 1)
	add(err)
	_, err = e.c.GetOrgRuleset(ctx, tok, ".", 1)
	add(err)
	_, err = e.c.GetOrgRuleset(ctx, tok, "acme", 0)
	add(err)
	_, err = e.c.GetRepoRuleset(ctx, tok, "o/r", -1)
	add(err)
	for _, ref := range []string{"", "-x", "a//b", "a/../b", "..", "a/", "x.lock", "a/x.lock/b", "a b", "a~b", "a^b", "a:b", "a?b", "a*b", "a[b", "a\\b", "a\x01b", ".hidden", "a@{b", "@", "a."} {
		_, err = e.c.RefProtected(ctx, tok, "o/r", ref)
		add(err)
	}
	for _, s := range []string{"", "abc", strings.Repeat("A", 40), strings.Repeat("a", 41), strings.Repeat("g", 40), "../x", strings.Repeat("a", 39) + "/"} {
		_, err = e.c.CheckRuns(ctx, tok, "o/r", s)
		add(err)
	}
	for i, err := range errs {
		if err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if got := len(e.fake.Requests()); got != before {
		t.Fatalf("%d requests sent", got-before)
	}
}

func TestRefProtectedAcceptsNormalNames(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	e.fake.SetRules("o/r", "release/v1.2-rc", []string{"deletion"})
	got, err := e.c.RefProtected(context.Background(), tok, "o/r", "release/v1.2-rc")
	if err != nil || !got {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestMintTokenBadJWT(t *testing.T) {
	e := setup(t)
	e.fake.AddInstallation(appID, 7, 10)
	e.fake.AddRepo(7, core.Repo{ID: 1, OwnerID: 10, Name: "a", FullName: "o/a"})
	_, err := e.c.MintToken(context.Background(), "bad.jwt.x", 7, []int64{1}, core.Permissions{"contents": "read"})
	if err == nil || errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
}

func TestRevokeIdempotent(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	for i := range 2 {
		if err := e.c.RevokeToken(context.Background(), tok); err != nil {
			t.Fatalf("revoke %d: %v", i, err)
		}
	}
	if e.fake.TokenValid(tok) {
		t.Fatal("still valid")
	}
}

func TestUnavailableMapping(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	ctx := context.Background()
	call := func() error { _, err := e.c.CheckRuns(ctx, tok, "o/r", testSHA); return err }
	path := "/repos/o/r/commits/" + testSHA + "/check-runs"

	for _, st := range []int{500, 502, 503, 429} {
		e.fake.FailNext(path, st)
		if err := call(); !errors.Is(err, core.ErrUnavailable) {
			t.Errorf("status %d: err = %v", st, err)
		}
	}
	e.fake.RateLimitNext(path)
	if err := call(); !errors.Is(err, core.ErrUnavailable) {
		t.Errorf("rate limit: err = %v", err)
	}
	for _, st := range []int{400, 403, 404, 422} {
		e.fake.FailNext(path, st)
		err := call()
		if err == nil || errors.Is(err, core.ErrUnavailable) {
			t.Errorf("status %d: err = %v", st, err)
		}
		if err != nil && strings.Contains(err.Error(), "injected") {
			t.Errorf("error leaks body: %v", err)
		}
	}
	// A cancelled context and a dead server are transport errors.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := e.c.CheckRuns(cctx, tok, "o/r", testSHA); !errors.Is(err, core.ErrUnavailable) {
		t.Errorf("cancelled: err = %v", err)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	if _, err := github.New(dead.URL, http.DefaultClient).CheckRuns(ctx, tok, "o/r", testSHA); !errors.Is(err, core.ErrUnavailable) {
		t.Errorf("dead server: err = %v", err)
	}
}

func TestOversizedBodyRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"total_count":0,"check_runs":[`)
		chunk := strings.Repeat(" ", 1<<20)
		for range 11 {
			fmt.Fprint(w, chunk)
		}
		fmt.Fprint(w, `]}`)
	}))
	defer srv.Close()
	if _, err := github.New(srv.URL, srv.Client()).CheckRuns(context.Background(), "t", "o/r", testSHA); err == nil {
		t.Fatal("want error")
	}
}

func TestConvertManifest(t *testing.T) {
	e := setup(t)
	want := core.Conversion{
		AppID: 12, OwnerID: 34, OwnerLogin: "acme", Slug: "acme-deps", ClientID: "cid",
		PEM: []byte("pem-bytes"), WebhookSecret: []byte("whs"), ClientSecret: []byte("cs"),
		Permissions: core.Permissions{"pull_requests": "write"}, Events: []string{"pull_request"},
	}
	e.fake.SetConversion("code/1", want)
	got, err := e.c.ConvertManifest(context.Background(), "code/1")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if _, err := e.c.ConvertManifest(context.Background(), "code/1"); err == nil {
		t.Fatal("code reuse should fail")
	}
}

func TestGetApp(t *testing.T) {
	e := setup(t)
	want := core.AppInfo{ID: 7, OwnerID: 10, Permissions: core.Permissions{"contents": "read"}, Events: []string{"push"}}
	e.fake.SetApp("acme-release", want)
	got, err := e.c.GetApp(context.Background(), "acme-release")
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v err=%v", got, err)
	}
	if _, err := e.c.GetApp(context.Background(), "nope"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("missing app: %v", err)
	}
	if _, err := e.c.GetApp(context.Background(), ""); err == nil {
		t.Fatal("empty slug accepted")
	}
	for _, r := range e.fake.Requests() {
		if r.Path == "/apps/acme-release" {
			return
		}
	}
	t.Fatal("no request to /apps/acme-release")
}

func TestAppIDForJWT(t *testing.T) {
	e := setup(t)
	id, err := e.c.AppIDForJWT(context.Background(), e.jwt)
	if err != nil || id != appID {
		t.Fatalf("id=%d err=%v", id, err)
	}
	e.fake.ReportAppAs(appID, 123)
	if id, err := e.c.AppIDForJWT(context.Background(), e.jwt); err != nil || id != 123 {
		t.Fatalf("reported id=%d err=%v", id, err)
	}
	if _, err := e.c.AppIDForJWT(context.Background(), "bad.jwt.token"); !errors.Is(err, core.ErrUnauthorized) {
		t.Fatalf("bad jwt: %v", err)
	}
}
