package github

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var _ core.ManifestAPI = (*Client)(nil)

// ConvertManifest exchanges the one-time manifest code; GitHub needs no auth for it.
func (c *Client) ConvertManifest(ctx context.Context, code string) (core.Conversion, error) {
	if c.base == nil {
		return core.Conversion{}, errors.New("github: invalid base url")
	}
	if code == "" {
		return core.Conversion{}, errors.New("github: empty manifest code")
	}
	var out struct {
		ID            int64             `json:"id"`
		Slug          string            `json:"slug"`
		ClientID      string            `json:"client_id"`
		ClientSecret  string            `json:"client_secret"`
		WebhookSecret string            `json:"webhook_secret"`
		PEM           string            `json:"pem"`
		Permissions   map[string]string `json:"permissions"`
		Events        []string          `json:"events"`
		Owner         struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
		} `json:"owner"`
	}
	u := c.base.String() + "/app-manifests/" + url.PathEscape(code) + "/conversions"
	if _, err := c.do(ctx, http.MethodPost, u, "", nil, &out); err != nil {
		return core.Conversion{}, err
	}
	return core.Conversion{
		AppID: out.ID, OwnerID: out.Owner.ID, OwnerLogin: out.Owner.Login, Slug: out.Slug, ClientID: out.ClientID,
		PEM: []byte(out.PEM), WebhookSecret: []byte(out.WebhookSecret), ClientSecret: []byte(out.ClientSecret),
		Permissions: core.Permissions(out.Permissions), Events: out.Events,
	}, nil
}
