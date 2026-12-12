package github

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var _ core.RulesetAPI = (*Client)(nil)

func (c *Client) GetOrgRuleset(ctx context.Context, token, org string, id int64) ([]core.BypassActor, error) {
	if !validSegment(org) {
		return nil, errors.New("github: empty org")
	}
	if err := validID(id); err != nil {
		return nil, err
	}
	return c.ruleset(ctx, token, fmt.Sprintf("/orgs/%s/rulesets/%d", url.PathEscape(org), id))
}

func (c *Client) GetRepoRuleset(ctx context.Context, token, repoFullName string, id int64) ([]core.BypassActor, error) {
	rp, err := repoPath(repoFullName)
	if err != nil {
		return nil, err
	}
	if err := validID(id); err != nil {
		return nil, err
	}
	return c.ruleset(ctx, token, fmt.Sprintf("%s/rulesets/%d", rp, id))
}

func (c *Client) ruleset(ctx context.Context, token, path string) ([]core.BypassActor, error) {
	var out struct {
		BypassActors []struct {
			ActorID   int64  `json:"actor_id"`
			ActorType string `json:"actor_type"`
		} `json:"bypass_actors"`
	}
	if err := c.get(ctx, path, token, &out); err != nil {
		return nil, err
	}
	actors := make([]core.BypassActor, 0, len(out.BypassActors))
	for _, a := range out.BypassActors {
		actors = append(actors, core.BypassActor{ActorID: a.ActorID, ActorType: a.ActorType})
	}
	return actors, nil
}
