package github_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestGetPullRequest(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	want := core.PullRequest{Number: 5, NodeID: "PR_x", HeadSHA: "abc", HeadRef: "dep/x", BaseRef: "main",
		State: "open", AuthorLogin: "dependabot[bot]", AuthorID: 49699333, AuthorType: "Bot", Draft: true}
	e.fake.AddPR("o/r", want, nil, nil)
	got, err := e.c.GetPullRequest(context.Background(), tok, "o/r", 5)
	if err != nil || got != want {
		t.Fatalf("got %+v err %v", got, err)
	}
	if _, err := e.c.GetPullRequest(context.Background(), tok, "o/r", 6); err == nil {
		t.Fatal("want error for missing PR")
	}
}

func TestListPRFilesPaginates(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	var files []core.PRFile
	for i := range 250 {
		files = append(files, core.PRFile{Filename: fmt.Sprintf("f%d", i), Status: "modified", Patch: "@@"})
	}
	e.fake.AddPR("o/r", core.PullRequest{Number: 1}, files, nil)
	got, err := e.c.ListPRFiles(context.Background(), tok, "o/r", 1)
	if err != nil || !reflect.DeepEqual(got, files) {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestListPRFilesAtGitHubCapErrors(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	files := make([]core.PRFile, 3000)
	e.fake.AddPR("o/r", core.PullRequest{Number: 1}, files, nil)
	if _, err := e.c.ListPRFiles(context.Background(), tok, "o/r", 1); err == nil {
		t.Fatal("want error")
	}
}

func TestListPRCommits(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	want := []core.PRCommit{
		{SHA: "a1", AuthorID: 1, CommitterID: 1, Verified: true, VerificationReason: "valid"},
		{SHA: "a2", AuthorID: 1, CommitterID: 19864447, Verified: false, VerificationReason: "unsigned"},
		{SHA: "a3", AuthorID: 1, CommitterID: 0, Verified: false, VerificationReason: "unknown_key"},
	}
	e.fake.AddPR("o/r", core.PullRequest{Number: 1}, nil, nil)
	e.fake.SetPRCommits("o/r", 1, want)
	got, err := e.c.ListPRCommits(context.Background(), tok, "o/r", 1)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v err=%v", got, err)
	}
}

func TestListPRCommitsPaginates(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	ids := make([]int64, 120)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	e.fake.AddPR("o/r", core.PullRequest{Number: 1}, nil, ids)
	got, err := e.c.ListPRCommits(context.Background(), tok, "o/r", 1)
	if err != nil || len(got) != 120 || got[119].AuthorID != 120 {
		t.Fatalf("len=%d err=%v", len(got), err)
	}
}

func TestListPRCommitsNullAuthorFailsClosed(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	e.fake.AddPR("o/r", core.PullRequest{Number: 1}, nil, []int64{1, 0, 3})
	got, err := e.c.ListPRCommits(context.Background(), tok, "o/r", 1)
	if err == nil || got != nil {
		t.Fatalf("got %v err %v", got, err)
	}
}

func TestListPRCommitsTruncationFailsClosed(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	ids := make([]int64, 300)
	for i := range ids {
		ids[i] = 1
	}
	e.fake.AddPR("o/r", core.PullRequest{Number: 1}, nil, ids)
	got, err := e.c.ListPRCommits(context.Background(), tok, "o/r", 1)
	if err == nil || got != nil {
		t.Fatalf("got %d commits, err %v", len(got), err)
	}
}

func TestApprove(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	e.fake.AddPR("o/r", core.PullRequest{Number: 3}, nil, nil)
	if err := e.c.Approve(context.Background(), tok, "o/r", 3, "deadbeef"); err != nil {
		t.Fatal(err)
	}
	last := e.fake.Requests()[len(e.fake.Requests())-1]
	body, _ := last.Body.(map[string]any)
	if last.Path != "/repos/o/r/pulls/3/reviews" || body["event"] != "APPROVE" || body["commit_id"] != "deadbeef" || len(body) != 2 {
		t.Fatalf("req = %+v", last)
	}
}

func TestEnableAutoMerge(t *testing.T) {
	e := setup(t)
	tok := e.instToken(t)
	e.fake.AddPR("o/r", core.PullRequest{Number: 3, NodeID: "PR_node", HeadSHA: "abc"}, nil, nil)
	if err := e.c.EnableAutoMerge(context.Background(), tok, "PR_node", "squash", "abc"); err != nil {
		t.Fatal(err)
	}
	last := e.fake.Requests()[len(e.fake.Requests())-1]
	body, _ := last.Body.(map[string]any)
	vars, _ := body["variables"].(map[string]any)
	if last.Path != "/graphql" || vars["id"] != "PR_node" || vars["method"] != "SQUASH" || vars["oid"] != "abc" {
		t.Fatalf("req = %+v", last)
	}
	// GraphQL reports errors with HTTP 200.
	err := e.c.EnableAutoMerge(context.Background(), tok, "PR_missing", "squash", "abc")
	if err == nil || errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err = %v", err)
	}
	// A head that moved is refused, and an empty expected head never reaches GitHub.
	if err := e.c.EnableAutoMerge(context.Background(), tok, "PR_node", "squash", "moved"); err == nil {
		t.Fatal("moved head accepted")
	}
	n := len(e.fake.Requests())
	if err := e.c.EnableAutoMerge(context.Background(), tok, "PR_node", "squash", ""); err == nil || len(e.fake.Requests()) != n {
		t.Fatalf("empty head: err=%v", err)
	}
}
