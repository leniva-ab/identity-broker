package github_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestRefProtectedRules(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	cases := map[string]struct {
		rules []string
		want  bool
	}{
		"none":             {nil, false},
		"only-unrelated":   {[]string{"required_linear_history", "creation"}, false},
		"deletion":         {[]string{"deletion"}, true},
		"non_fast_forward": {[]string{"creation", "non_fast_forward"}, true},
		"pull_request":     {[]string{"pull_request"}, true},
		"update":           {[]string{"update"}, true},
	}
	for name, tc := range cases {
		e.fake.SetRules("o/r", "release/"+name, tc.rules)
		got, err := e.c.RefProtected(context.Background(), tok, "o/r", "release/"+name)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v err %v", name, got, err)
		}
	}
}

func TestCheckRuns(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	want := []core.CheckRun{
		{Name: "ci", Status: "completed", Conclusion: "success", AppID: 15368},
		{Name: "lint", Status: "in_progress", AppID: 15368},
	}
	e.fake.SetCheckRuns("o/r", testSHA, want)
	got, err := e.c.CheckRuns(context.Background(), tok, "o/r", testSHA)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v err %v", got, err)
	}
}

func TestRepoEmpty409(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	e.fake.SetRepoEmpty("o/empty", true)
	e.fake.SetRepoEmpty("o/full", false)
	if got, err := e.c.RepoEmpty(context.Background(), tok, "o/empty"); err != nil || !got {
		t.Fatalf("empty: %v %v", got, err)
	}
	if got, err := e.c.RepoEmpty(context.Background(), tok, "o/full"); err != nil || got {
		t.Fatalf("full: %v %v", got, err)
	}
	if _, err := e.c.RepoEmpty(context.Background(), tok, "o/missing"); err == nil {
		t.Fatal("404 must be an error")
	}
}

func TestAnswerDeployment(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	cb := e.fake.URL + "/repos/o/r/actions/runs/9/deployment_protection_rule"
	if err := e.c.AnswerDeployment(context.Background(), tok, cb, "prod", "approved", "ok"); err != nil {
		t.Fatal(err)
	}
	last := e.fake.Requests()[len(e.fake.Requests())-1]
	body, _ := last.Body.(map[string]any)
	if last.Path != "/repos/o/r/actions/runs/9/deployment_protection_rule" || len(body) != 3 ||
		body["environment_name"] != "prod" || body["state"] != "approved" || body["comment"] != "ok" {
		t.Fatalf("req = %+v", last)
	}
}

func TestAnswerDeploymentRefusesForeignCallback(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	before := len(e.fake.Requests())
	for _, cb := range []string{
		"https://evil.example/repos/o/r/actions/runs/9/deployment_protection_rule",
		strings.Replace(e.fake.URL, "http://", "https://", 1) + "/x",
		"http://user@" + strings.TrimPrefix(e.fake.URL, "http://") + "/x",
		"http://127.0.0.1.evil.example/x",
		"/relative/path",
		"::bad",
	} {
		if err := e.c.AnswerDeployment(context.Background(), tok, cb, "prod", "approved", ""); err == nil {
			t.Errorf("accepted %q", cb)
		}
	}
	if len(e.fake.Requests()) != before {
		t.Fatal("request was sent")
	}
}

func TestRulesets(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	want := []core.BypassActor{{ActorID: 12, ActorType: "Integration"}, {ActorID: 1, ActorType: "RepositoryRole"}}
	e.fake.SetRuleset("acme", 5, want)
	e.fake.SetRuleset("acme/svc", 6, want[:1])
	got, err := e.c.GetOrgRuleset(context.Background(), tok, "acme", 5)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("org: %+v %v", got, err)
	}
	got, err = e.c.GetRepoRuleset(context.Background(), tok, "acme/svc", 6)
	if err != nil || !reflect.DeepEqual(got, want[:1]) {
		t.Fatalf("repo: %+v %v", got, err)
	}
	if _, err := e.c.GetOrgRuleset(context.Background(), tok, "acme", 99); err == nil {
		t.Fatal("want error")
	}
}

func TestGetDeployment(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	sha := strings.Repeat("a", 40)
	e.fake.SetDeployment("o/r", core.Deployment{ID: 5, Ref: "main", SHA: sha, Environment: "prod"})
	got, err := e.c.GetDeployment(context.Background(), tok, "o/r", 5)
	if err != nil || got != (core.Deployment{ID: 5, Ref: "main", SHA: sha, Environment: "prod"}) {
		t.Fatalf("got %+v %v", got, err)
	}
	e.fake.SetDeployment("o/r", core.Deployment{ID: 6, Ref: "main", SHA: "XYZ", Environment: "prod"})
	e.fake.SetDeployment("o/r", core.Deployment{ID: 7, Ref: "main", SHA: strings.Repeat("b", 64), Environment: "prod"})
	for name, c := range map[string]struct {
		repo string
		id   int64
	}{"bad sha": {"o/r", 6}, "zero id": {"o/r", 0}, "negative id": {"o/r", -1}, "missing": {"o/r", 99}, "bad repo": {"nope", 5}} {
		if _, err := e.c.GetDeployment(context.Background(), tok, c.repo, c.id); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := e.c.GetDeployment(context.Background(), tok, "o/r", 7); err != nil {
		t.Fatalf("sha-256 id rejected: %v", err)
	}
}

func TestBranchHeadAndRunSuite(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	ctx := context.Background()
	sha := strings.Repeat("c", 40)
	e.fake.SetBranch("o/r", "release/v1", sha)
	e.fake.SetBranch("o/r", "bad", "nothex")
	if got, err := e.c.BranchHead(ctx, tok, "o/r", "release/v1"); err != nil || got != sha {
		t.Fatalf("head %q %v", got, err)
	}
	for _, br := range []string{"missing", "bad", "", "a..b"} {
		if _, err := e.c.BranchHead(ctx, tok, "o/r", br); err == nil {
			t.Errorf("branch %q accepted", br)
		}
	}
	e.fake.SetRun("o/r", 9, 321)
	if got, err := e.c.RunCheckSuiteID(ctx, tok, "o/r", 9); err != nil || got != 321 {
		t.Fatalf("suite %d %v", got, err)
	}
	for _, id := range []int64{0, -1, 10} {
		if _, err := e.c.RunCheckSuiteID(ctx, tok, "o/r", id); err == nil {
			t.Errorf("run %d accepted", id)
		}
	}
	e.fake.SetCheckRuns("o/r", sha, []core.CheckRun{{Name: "ci", Status: "waiting", AppID: 1, CheckSuiteID: 321}})
	runs, err := e.c.CheckRuns(ctx, tok, "o/r", sha)
	if err != nil || len(runs) != 1 || runs[0].CheckSuiteID != 321 {
		t.Fatalf("runs %+v %v", runs, err)
	}
}
