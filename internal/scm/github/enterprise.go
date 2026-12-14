package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var _ core.EnterpriseAPI = (*Client)(nil)

// FindEnterpriseInstallation finds the installation whose account is the enterprise slug.
func (c *Client) FindEnterpriseInstallation(ctx context.Context, appJWT, enterprise string) (int64, error) {
	if !validSegment(enterprise) {
		return 0, errors.New("github: invalid enterprise")
	}
	var found int64
	err := c.paged(ctx, "/app/installations?per_page=100", appJWT, func(body json.RawMessage) error {
		var page []struct {
			ID      int64 `json:"id"`
			Account struct {
				Slug string `json:"slug"`
			} `json:"account"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode installations")
		}
		for _, in := range page {
			if found == 0 && in.Account.Slug == enterprise {
				found = in.ID
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if found == 0 {
		return 0, fmt.Errorf("github: no installation on the enterprise: %w", core.ErrNotFound)
	}
	return found, nil
}

// MintEnterpriseToken refuses empty permissions: GitHub would read them as every permission.
func (c *Client) MintEnterpriseToken(ctx context.Context, appJWT string, installationID int64, p core.Permissions) (core.Token, error) {
	if len(p) == 0 {
		return core.Token{}, errors.New("github: mint requires explicit permissions")
	}
	return c.mint(ctx, appJWT, installationID, nil, p)
}

func (c *Client) enterpriseInstallPath(enterprise, org string) (string, error) {
	if c.base == nil {
		return "", errors.New("github: invalid base url")
	}
	if !validSegment(enterprise) || !validSegment(org) {
		return "", errors.New("github: invalid enterprise or organization")
	}
	return c.base.String() + "/enterprises/" + url.PathEscape(enterprise) + "/apps/organizations/" + url.PathEscape(org) + "/installations", nil
}

// InstallOnOrg refuses an empty name list: GitHub would not install on "selected" nothing.
func (c *Client) InstallOnOrg(ctx context.Context, token, enterprise, org, clientID string, repoNames []string) (int64, error) {
	path, err := c.enterpriseInstallPath(enterprise, org)
	if err != nil {
		return 0, err
	}
	if clientID == "" || len(repoNames) == 0 {
		return 0, errors.New("github: install requires a client id and repository names")
	}
	body := struct {
		ClientID            string   `json:"client_id"`
		RepositorySelection string   `json:"repository_selection"`
		Repositories        []string `json:"repositories"`
	}{clientID, "selected", repoNames}
	var out struct {
		ID int64 `json:"id"`
	}
	if _, err := c.do(ctx, http.MethodPost, path, token, body, &out); err != nil {
		return 0, err
	}
	if out.ID <= 0 {
		return 0, errors.New("github: incomplete installation response")
	}
	return out.ID, nil
}

func (c *Client) AddRepos(ctx context.Context, token, enterprise, org string, installationID int64, repoNames []string) error {
	path, err := c.enterpriseInstallPath(enterprise, org)
	if err != nil {
		return err
	}
	if err := validID(installationID); err != nil {
		return err
	}
	if len(repoNames) == 0 {
		return errors.New("github: add requires repository names")
	}
	body := struct {
		Repositories []string `json:"repositories"`
	}{repoNames}
	_, err = c.do(ctx, http.MethodPatch, path+"/"+strconv.FormatInt(installationID, 10)+"/repositories/add", token, body, nil)
	return err
}

// AccessibleRepos pages through the repositories the enterprise can install Apps on in org.
func (c *Client) AccessibleRepos(ctx context.Context, token, enterprise, org string) ([]core.Repo, error) {
	if c.base == nil {
		return nil, errors.New("github: invalid base url")
	}
	if !validSegment(enterprise) || !validSegment(org) {
		return nil, errors.New("github: invalid enterprise or organization")
	}
	path := "/enterprises/" + url.PathEscape(enterprise) + "/apps/installable_organizations/" + url.PathEscape(org) + "/accessible_repositories?per_page=100"
	repos := []core.Repo{}
	err := c.paged(ctx, path, token, func(body json.RawMessage) error {
		var page []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode accessible repositories")
		}
		for _, r := range page {
			repos = append(repos, core.Repo{ID: r.ID, Name: r.Name})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return repos, nil
}
