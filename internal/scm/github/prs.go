package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var _ core.PRAPI = (*Client)(nil)

// maxPRFiles is GitHub's cap (a list this long may be truncated) on the files endpoint; beyond it the list is truncated.
const maxPRFiles = 3000

func (c *Client) GetPullRequest(ctx context.Context, token, repoFullName string, number int) (core.PullRequest, error) {
	if err := validID(int64(number)); err != nil {
		return core.PullRequest{}, err
	}
	rp, err := repoPath(repoFullName)
	if err != nil {
		return core.PullRequest{}, err
	}
	var out struct {
		Number int    `json:"number"`
		NodeID string `json:"node_id"`
		State  string `json:"state"`
		Draft  bool   `json:"draft"`
		Head   struct {
			SHA string `json:"sha"`
			Ref string `json:"ref"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
		User struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
			Type  string `json:"type"`
		} `json:"user"`
	}
	if err := c.get(ctx, fmt.Sprintf("%s/pulls/%d", rp, number), token, &out); err != nil {
		return core.PullRequest{}, err
	}
	return core.PullRequest{
		Number: out.Number, NodeID: out.NodeID, HeadSHA: out.Head.SHA, HeadRef: out.Head.Ref,
		BaseRef: out.Base.Ref, State: out.State, Draft: out.Draft,
		AuthorLogin: out.User.Login, AuthorID: out.User.ID, AuthorType: out.User.Type,
	}, nil
}

func (c *Client) ListPRFiles(ctx context.Context, token, repoFullName string, number int) ([]core.PRFile, error) {
	if err := validID(int64(number)); err != nil {
		return nil, err
	}
	rp, err := repoPath(repoFullName)
	if err != nil {
		return nil, err
	}
	var files []core.PRFile
	err = c.paged(ctx, fmt.Sprintf("%s/pulls/%d/files?per_page=100", rp, number), token, func(body json.RawMessage) error {
		var page []struct {
			Filename string `json:"filename"`
			Status   string `json:"status"`
			Patch    string `json:"patch"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode pr files")
		}
		for _, f := range page {
			files = append(files, core.PRFile{Filename: f.Filename, Status: f.Status, Patch: f.Patch})
		}
		if len(files) >= maxPRFiles {
			return errors.New("github: pull request files list may be truncated (3000 or more)")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// maxPRCommits is GitHub's cap on the pull request commits endpoint, which truncates silently.
const maxPRCommits = 250

func (c *Client) ListPRCommits(ctx context.Context, token, repoFullName string, number int) ([]core.PRCommit, error) {
	if err := validID(int64(number)); err != nil {
		return nil, err
	}
	rp, err := repoPath(repoFullName)
	if err != nil {
		return nil, err
	}
	var out []core.PRCommit
	err = c.paged(ctx, fmt.Sprintf("%s/pulls/%d/commits?per_page=100", rp, number), token, func(body json.RawMessage) error {
		var page []struct {
			SHA    string `json:"sha"`
			Author *struct {
				ID int64 `json:"id"`
			} `json:"author"`
			Committer *struct {
				ID int64 `json:"id"`
			} `json:"committer"`
			Commit struct {
				Verification struct {
					Verified bool   `json:"verified"`
					Reason   string `json:"reason"`
				} `json:"verification"`
			} `json:"commit"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode pr commits")
		}
		for _, cm := range page {
			if cm.Author == nil || cm.Author.ID == 0 {
				return errors.New("github: commit without a github author")
			}
			pc := core.PRCommit{SHA: cm.SHA, AuthorID: cm.Author.ID,
				Verified: cm.Commit.Verification.Verified, VerificationReason: cm.Commit.Verification.Reason}
			if cm.Committer != nil {
				pc.CommitterID = cm.Committer.ID
			}
			out = append(out, pc)
		}
		if len(out) >= maxPRCommits {
			return errors.New("github: pull request commits list may be truncated (250 or more)")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (c *Client) Approve(ctx context.Context, token, repoFullName string, number int, commitSHA string) error {
	if err := validID(int64(number)); err != nil {
		return err
	}
	rp, err := repoPath(repoFullName)
	if err != nil {
		return err
	}
	body := struct {
		Event    string `json:"event"`
		CommitID string `json:"commit_id"`
	}{"APPROVE", commitSHA}
	_, err = c.do(ctx, http.MethodPost, fmt.Sprintf("%s%s/pulls/%d/reviews", c.base, rp, number), token, body, nil)
	return err
}

const autoMergeMutation = `mutation($id: ID!, $method: PullRequestMergeMethod!, $oid: GitObjectID!) {
  enablePullRequestAutoMerge(input: {pullRequestId: $id, mergeMethod: $method, expectedHeadOid: $oid}) { clientMutationId }
}`

func (c *Client) EnableAutoMerge(ctx context.Context, token, prNodeID, method, expectedHeadOID string) error {
	if c.base == nil {
		return errors.New("github: invalid base url")
	}
	m := strings.ToUpper(method)
	if m != "MERGE" && m != "SQUASH" && m != "REBASE" {
		return errors.New("github: invalid merge method")
	}
	if expectedHeadOID == "" {
		return errors.New("github: auto-merge needs the expected head commit")
	}
	body := map[string]any{"query": autoMergeMutation, "variables": map[string]any{"id": prNodeID, "method": m, "oid": expectedHeadOID}}
	var out struct {
		Errors []json.RawMessage `json:"errors"`
	}
	if _, err := c.do(ctx, http.MethodPost, c.base.String()+"/graphql", token, body, &out); err != nil {
		return err
	}
	if len(out.Errors) > 0 {
		return errors.New("github: enable auto-merge rejected")
	}
	return nil
}
