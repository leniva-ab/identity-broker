package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var _ core.DeployAPI = (*Client)(nil)

var protectingRules = map[string]bool{"deletion": true, "non_fast_forward": true, "pull_request": true, "update": true}

func (c *Client) RefProtected(ctx context.Context, token, repoFullName, branch string) (bool, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return false, err
	}
	if !validRef(branch) {
		return false, errors.New("github: invalid branch name")
	}
	protected := false
	err = c.paged(ctx, rp+"/rules/branches/"+escapeRef(branch)+"?per_page=100", token, func(body json.RawMessage) error {
		var rules []struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(body, &rules); err != nil {
			return errors.New("github: decode rules")
		}
		for _, r := range rules {
			protected = protected || protectingRules[r.Type]
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return protected, nil
}

func escapeRef(ref string) string {
	// Slashes stay: GitHub takes the branch as the rest of the path.
	var out []byte
	start := 0
	for i := 0; i <= len(ref); i++ {
		if i == len(ref) || ref[i] == '/' {
			out = append(out, url.PathEscape(ref[start:i])...)
			if i < len(ref) {
				out = append(out, '/')
			}
			start = i + 1
		}
	}
	return string(out)
}

func (c *Client) GetDeployment(ctx context.Context, token, repoFullName string, id int64) (core.Deployment, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return core.Deployment{}, err
	}
	if err := validID(id); err != nil {
		return core.Deployment{}, err
	}
	var out struct {
		ID          int64  `json:"id"`
		Ref         string `json:"ref"`
		SHA         string `json:"sha"`
		Environment string `json:"environment"`
	}
	if err := c.get(ctx, fmt.Sprintf("%s/deployments/%d", rp, id), token, &out); err != nil {
		return core.Deployment{}, err
	}
	if out.ID != id || !validSHA(out.SHA) {
		return core.Deployment{}, errors.New("github: malformed deployment")
	}
	return core.Deployment{ID: out.ID, Ref: out.Ref, SHA: out.SHA, Environment: out.Environment}, nil
}

func (c *Client) CheckRuns(ctx context.Context, token, repoFullName, sha string) ([]core.CheckRun, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return nil, err
	}
	if !validSHA(sha) {
		return nil, errors.New("github: invalid commit sha")
	}
	var runs []core.CheckRun
	err = c.paged(ctx, rp+"/commits/"+url.PathEscape(sha)+"/check-runs?per_page=100", token, func(body json.RawMessage) error {
		var page struct {
			CheckRuns []struct {
				Name       string  `json:"name"`
				Status     string  `json:"status"`
				Conclusion *string `json:"conclusion"`
				App        struct {
					ID int64 `json:"id"`
				} `json:"app"`
				CheckSuite struct {
					ID int64 `json:"id"`
				} `json:"check_suite"`
			} `json:"check_runs"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode check runs")
		}
		for _, r := range page.CheckRuns {
			cr := core.CheckRun{Name: r.Name, Status: r.Status, AppID: r.App.ID, CheckSuiteID: r.CheckSuite.ID}
			if r.Conclusion != nil {
				cr.Conclusion = *r.Conclusion
			}
			runs = append(runs, cr)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return runs, nil
}

// AnswerDeployment refuses any callback URL off the adapter's own base host:
// the URL comes from a webhook payload, so it is attacker-influenced.
func (c *Client) AnswerDeployment(ctx context.Context, token, callbackURL, environment, state, comment string) error {
	u, err := url.Parse(callbackURL)
	if err != nil || !c.sameHost(u) {
		return errors.New("github: deployment callback outside base host")
	}
	body := struct {
		Environment string `json:"environment_name"`
		State       string `json:"state"`
		Comment     string `json:"comment"`
	}{environment, state, comment}
	_, err = c.do(ctx, http.MethodPost, u.String(), token, body, nil)
	return err
}

func (c *Client) RepoEmpty(ctx context.Context, token, repoFullName string) (bool, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return false, err
	}
	err = c.get(ctx, rp+"/commits?per_page=1", token, nil)
	switch {
	case err == nil:
		return false, nil
	case statusOf(err) == http.StatusConflict:
		return true, nil
	default:
		return false, err
	}
}

func (c *Client) BranchHead(ctx context.Context, token, repoFullName, branch string) (string, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return "", err
	}
	if !validRef(branch) {
		return "", errors.New("github: invalid branch name")
	}
	var out struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := c.get(ctx, rp+"/branches/"+escapeRef(branch), token, &out); err != nil {
		return "", err
	}
	if !validSHA(out.Commit.SHA) {
		return "", errors.New("github: malformed branch head")
	}
	return out.Commit.SHA, nil
}

func (c *Client) RunCheckSuiteID(ctx context.Context, token, repoFullName string, runID int64) (int64, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return 0, err
	}
	if err := validID(runID); err != nil {
		return 0, err
	}
	var out struct {
		CheckSuiteID int64 `json:"check_suite_id"`
	}
	if err := c.get(ctx, fmt.Sprintf("%s/actions/runs/%d", rp, runID), token, &out); err != nil {
		return 0, err
	}
	if out.CheckSuiteID <= 0 {
		return 0, errors.New("github: workflow run has no check suite")
	}
	return out.CheckSuiteID, nil
}
