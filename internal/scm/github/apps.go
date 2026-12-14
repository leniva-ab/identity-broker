package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var _ core.AppAPI = (*Client)(nil)

func (c *Client) FindInstallation(ctx context.Context, appJWT string, ownerID int64) (int64, error) {
	var found int64
	err := c.paged(ctx, "/app/installations?per_page=100", appJWT, func(body json.RawMessage) error {
		var page []struct {
			ID      int64 `json:"id"`
			Account struct {
				ID int64 `json:"id"`
			} `json:"account"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode installations")
		}
		for _, in := range page {
			if found == 0 && in.Account.ID == ownerID {
				found = in.ID
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if found == 0 {
		return 0, core.Deny(403, core.ReasonOwnerNotTrusted)
	}
	return found, nil
}

func (c *Client) InstallationRepos(ctx context.Context, appJWT string, installationID int64) (repos []core.Repo, err error) {
	tok, err := c.mint(ctx, appJWT, installationID, nil, core.Permissions{"metadata": "read"})
	if err != nil {
		return nil, err
	}
	defer func() {
		// Revoke even when the caller's context is gone.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if rerr := c.RevokeToken(rctx, tok.Value); rerr != nil && err == nil {
			repos, err = nil, rerr
		}
	}()
	err = c.paged(ctx, "/installation/repositories?per_page=100", tok.Value, func(body json.RawMessage) error {
		var page struct {
			Repositories []struct {
				ID       int64  `json:"id"`
				Name     string `json:"name"`
				FullName string `json:"full_name"`
				Owner    struct {
					ID int64 `json:"id"`
				} `json:"owner"`
			} `json:"repositories"`
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return errors.New("github: decode repositories")
		}
		for _, r := range page.Repositories {
			repos = append(repos, core.Repo{ID: r.ID, OwnerID: r.Owner.ID, Name: r.Name, FullName: r.FullName})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return repos, nil
}

// MintToken refuses an empty repository list: GitHub would read it as "all repositories".
func (c *Client) MintToken(ctx context.Context, appJWT string, installationID int64, repoIDs []int64, p core.Permissions) (core.Token, error) {
	if len(repoIDs) == 0 {
		return core.Token{}, errors.New("github: mint requires at least one repository id")
	}
	if len(p) == 0 {
		// GitHub reads empty permissions as every permission of the installation.
		return core.Token{}, errors.New("github: mint requires explicit permissions")
	}
	return c.mint(ctx, appJWT, installationID, repoIDs, p)
}

func (c *Client) mint(ctx context.Context, appJWT string, installationID int64, repoIDs []int64, p core.Permissions) (core.Token, error) {
	if c.base == nil {
		return core.Token{}, errors.New("github: invalid base url")
	}
	if err := validID(installationID); err != nil {
		return core.Token{}, err
	}
	body := struct {
		RepositoryIDs []int64           `json:"repository_ids,omitempty"`
		Permissions   map[string]string `json:"permissions"`
	}{repoIDs, p}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	path := c.base.String() + "/app/installations/" + strconv.FormatInt(installationID, 10) + "/access_tokens"
	if _, err := c.do(ctx, http.MethodPost, path, appJWT, body, &out); err != nil {
		return core.Token{}, err
	}
	if out.Token == "" || out.ExpiresAt.IsZero() {
		return core.Token{}, errors.New("github: incomplete token response")
	}
	return core.Token{Value: out.Token, ExpiresAt: out.ExpiresAt}, nil
}

// RevokeToken treats 401 as success: the token is already revoked or expired.
func (c *Client) RevokeToken(ctx context.Context, token string) error {
	if c.base == nil {
		return errors.New("github: invalid base url")
	}
	_, err := c.do(ctx, http.MethodDelete, c.base.String()+"/installation/token", token, nil, nil)
	if err != nil && statusOf(err) == http.StatusUnauthorized {
		return nil
	}
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	return nil
}

// GetApp reads what GitHub publishes about an App; it needs no credential.
func (c *Client) GetApp(ctx context.Context, slug string) (core.AppInfo, error) {
	if c.base == nil {
		return core.AppInfo{}, errors.New("github: invalid base url")
	}
	if slug == "" {
		return core.AppInfo{}, errors.New("github: empty app slug")
	}
	var out struct {
		ID    int64 `json:"id"`
		Owner struct {
			ID int64 `json:"id"`
		} `json:"owner"`
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
	}
	if _, err := c.do(ctx, http.MethodGet, c.base.String()+"/apps/"+url.PathEscape(slug), "", nil, &out); err != nil {
		if statusOf(err) == http.StatusNotFound {
			return core.AppInfo{}, fmt.Errorf("get app: %w", core.ErrNotFound)
		}
		return core.AppInfo{}, err
	}
	if out.ID <= 0 || out.Owner.ID <= 0 {
		return core.AppInfo{}, errors.New("github: incomplete app response")
	}
	return core.AppInfo{ID: out.ID, OwnerID: out.Owner.ID, Permissions: core.Permissions(out.Permissions), Events: out.Events}, nil
}

// AppIDForJWT is the App GET /app says appJWT authenticates as.
func (c *Client) AppIDForJWT(ctx context.Context, appJWT string) (int64, error) {
	if c.base == nil {
		return 0, errors.New("github: invalid base url")
	}
	var out struct {
		ID int64 `json:"id"`
	}
	if _, err := c.do(ctx, http.MethodGet, c.base.String()+"/app", appJWT, nil, &out); err != nil {
		if statusOf(err) == http.StatusUnauthorized {
			return 0, fmt.Errorf("get app: %w", core.ErrUnauthorized)
		}
		return 0, err
	}
	if out.ID <= 0 {
		return 0, errors.New("github: incomplete app response")
	}
	return out.ID, nil
}
