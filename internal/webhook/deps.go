package webhook

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

// webFlowUserID is GitHub's web-flow user, the committer of commits made in the web UI.
const webFlowUserID = 19864447

var (
	readPerms    = core.Permissions{"pull_requests": "read", "contents": "read"}
	approvePerms = core.Permissions{"pull_requests": "write"}
	mergePerms   = core.Permissions{"pull_requests": "write", "contents": "write"}
)

// deps re-reads the pull request through the API and approves it, then enables auto-merge,
// only if every check passes. Any failure is no action.
func (rt *Router) deps(ctx context.Context, d delivery) {
	deny := func(check string) { rt.record(ctx, d, "no_action", check, nil) }
	fail := func(check string, err error) { rt.record(ctx, d, "error", check, err) }

	if d.event != "pull_request" {
		rt.record(ctx, d, "ignored", "event", nil)
		return
	}
	switch d.ev.Action {
	case "opened", "reopened", "synchronize":
	default:
		rt.record(ctx, d, "ignored", "action", nil)
		return
	}
	if d.ev.PullRequest.Draft {
		deny("draft")
		return
	}
	reg := d.reg
	bundle := rt.d.Bundles[reg.OwnerID]
	if bundle == nil || rt.d.Config == nil {
		deny("bundle")
		return
	}
	if !rt.targeted(bundle, d.ev.Repository.ID) {
		deny("target")
		return
	}
	owner, ok := rt.d.Config.Owner(reg.OwnerID)
	repo := d.ev.Repository.FullName
	if !ok || !strings.EqualFold(strings.SplitN(repo, "/", 2)[0], owner.Login) || d.ev.PullRequest.Number <= 0 {
		deny("repository")
		return
	}
	repoIDs := []int64{d.ev.Repository.ID}
	number := d.ev.PullRequest.Number

	read, release, err := rt.mint(ctx, reg.OwnerID, "deps-approve", repoIDs, readPerms)
	if err != nil {
		fail("mint", err)
		return
	}
	defer release()

	pr, err := rt.d.SCM.GetPullRequest(ctx, read, repo, number)
	if err != nil {
		fail("api", err)
		return
	}
	switch {
	case pr.State != "open":
		deny("state")
		return
	case pr.Draft:
		deny("draft")
		return
	case pr.HeadSHA == "" || pr.HeadSHA != d.ev.PullRequest.Head.SHA:
		deny("head")
		return
	}
	if pr.AuthorType != "Bot" || pr.AuthorID == 0 || !slices.Contains(rt.d.Config.DepsAuthorUserIDs, pr.AuthorID) {
		deny("author")
		return
	}
	self, err := rt.isRoleApp(ctx, reg.OwnerID, pr.AuthorLogin)
	if err != nil {
		fail("author", err)
		return
	}
	if self {
		deny("author")
		return
	}
	commits, err := rt.d.SCM.ListPRCommits(ctx, read, repo, number)
	if err != nil {
		fail("api", err)
		return
	}
	if len(commits) == 0 {
		deny("commits")
		return
	}
	// A writer can push with the bot's noreply email as author, so authorship alone proves
	// nothing: every commit must carry a valid signature and be committed by the bot or by
	// GitHub's web-flow (a rebase or update-branch click).
	for _, c := range commits {
		if c.AuthorID != pr.AuthorID || !c.Verified || c.VerificationReason != "valid" ||
			(c.CommitterID != pr.AuthorID && c.CommitterID != webFlowUserID) {
			deny("commits")
			return
		}
	}
	files, err := rt.d.SCM.ListPRFiles(ctx, read, repo, number)
	if err != nil {
		fail("api", err)
		return
	}
	// Commits and files were listed after the first read; the head must not have moved since.
	again, err := rt.d.SCM.GetPullRequest(ctx, read, repo, number)
	if err != nil {
		fail("api", err)
		return
	}
	if again.HeadSHA != pr.HeadSHA {
		deny("head")
		return
	}
	bumps, err := ParseBumps(files)
	if err != nil {
		deny("files")
		return
	}
	for _, b := range bumps {
		if !IsPatchOrMinor(b.From, b.To) {
			deny("versions")
			return
		}
	}

	approve, releaseApprove, err := rt.mint(ctx, reg.OwnerID, "deps-approve", repoIDs, approvePerms)
	if err != nil {
		fail("mint", err)
		return
	}
	defer releaseApprove()
	if err := rt.d.SCM.Approve(ctx, approve, repo, number, pr.HeadSHA); err != nil {
		fail("approve", err)
		return
	}
	merge, releaseMerge, err := rt.mint(ctx, reg.OwnerID, "deps-merge", repoIDs, mergePerms)
	if err != nil {
		rt.record(ctx, d, "approved_only", "merge", err)
		return
	}
	defer releaseMerge()
	if err := rt.d.SCM.EnableAutoMerge(ctx, merge, pr.NodeID, "SQUASH", pr.HeadSHA); err != nil {
		rt.record(ctx, d, "approved_only", "merge", err)
		return
	}
	rt.record(ctx, d, "approved", "", nil)
}

// targeted is true when a deps-approve rule lists the repository by ID and has not expired.
func (rt *Router) targeted(b *policy.Bundle, repoID int64) bool {
	now := rt.d.Now()
	for _, rule := range b.Policies["deps-approve"].Rules {
		if rule.Targets.Kind != policy.TargetListed || (rule.ExpiresAt != nil && !now.Before(*rule.ExpiresAt)) {
			continue
		}
		for _, r := range rule.Targets.Repositories {
			if r.ID == repoID {
				return true
			}
		}
	}
	return false
}

// isRoleApp is true when login is the bot of any role App of the owner (SPEC §6: no self-approval).
func (rt *Router) isRoleApp(ctx context.Context, owner int64, login string) (bool, error) {
	for _, role := range policy.Roles {
		if role == policy.RoleInstaller {
			// Enterprise permissions only: it can neither author nor approve a pull request.
			continue
		}
		reg, found, err := rt.d.Store.GetRegistration(ctx, owner, role)
		if err != nil {
			return false, err
		}
		if found && reg.Slug != "" && strings.EqualFold(login, reg.Slug+"[bot]") {
			return true, nil
		}
	}
	return false, nil
}

// mint returns a token and a release func that revokes it even if the request context ended.
func (rt *Router) mint(ctx context.Context, owner int64, role string, repoIDs []int64, perms core.Permissions) (string, func(), error) {
	tok, err := rt.d.Minter.MintInternal(ctx, owner, role, repoIDs, perms)
	if err != nil {
		return "", func() {}, err
	}
	return tok.Value, func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := rt.d.SCM.RevokeToken(rctx, tok.Value); err != nil {
			oplog.Failure(rt.d.Logger, "token revoke failed", "", err, "role", role, "owner_id", owner)
		}
	}, nil
}
