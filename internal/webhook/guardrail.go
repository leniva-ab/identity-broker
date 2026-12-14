package webhook

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

var (
	repoAdminReadPerms = core.Permissions{"administration": "read"}
	orgAdminReadPerms  = core.Permissions{"organization_administration": "read"}
)

// guardrail detects drift that weakens the controls the broker relies on (SPEC §8). It only
// writes alerts to the audit log; it never changes anything on GitHub.
func (rt *Router) guardrail(ctx context.Context, d delivery) {
	switch d.event {
	case "repository_ruleset":
		switch d.ev.Action {
		case "created", "edited", "deleted":
		default:
			rt.record(ctx, d, "ignored", "action", nil)
			return
		}
	case "installation_repositories":
		if d.ev.Action != "added" {
			rt.record(ctx, d, "ignored", "action", nil)
			return
		}
	default:
		rt.record(ctx, d, "ignored", "event", nil)
		return
	}
	bundle := rt.d.Bundles[d.reg.OwnerID]
	if bundle == nil || rt.d.Config == nil {
		rt.alert(ctx, d, "guardrail_unverifiable", nil)
		return
	}
	owner, ok := rt.d.Config.Owner(d.reg.OwnerID)
	if !ok {
		rt.alert(ctx, d, "guardrail_unverifiable", nil)
		return
	}
	if d.event == "installation_repositories" {
		rt.checkInstallation(ctx, d, bundle, owner.PolicyRepositoryID)
	} else {
		if d.ev.RepositoryRuleset.ID <= 0 {
			rt.alert(ctx, d, "ruleset_unreadable", nil)
			return
		}
		if d.ev.Action != "deleted" {
			rt.checkBypassActors(ctx, d, owner.Login)
		}
		if d.ev.Action != "created" {
			rt.checkProtection(ctx, d, bundle, owner.Login)
		}
	}
	rt.record(ctx, d, "checked", "guardrail", nil)
}

func (rt *Router) alert(ctx context.Context, d delivery, kind string, extra map[string]any) {
	detail := map[string]any{"alert": kind, "delivery": d.id, "event": d.event, "action": d.ev.Action}
	if d.ev.RepositoryRuleset.ID != 0 {
		detail["ruleset"] = d.ev.RepositoryRuleset.ID
	}
	maps.Copy(detail, extra)
	rt.write(ctx, core.AuditRecord{
		ID: rt.d.NewID(), Time: rt.d.Now(), Kind: "alert", Decision: "none", Role: d.reg.Role,
		OwnerID: d.reg.OwnerID, Detail: detail,
	})
}

// checkBypassActors re-reads the ruleset and alerts on every bypass actor that is neither an
// organization admin nor the App of one of the owner's roles.
func (rt *Router) checkBypassActors(ctx context.Context, d delivery, login string) {
	apps := map[int64]bool{}
	for _, role := range policy.Roles {
		if role == policy.RoleInstaller {
			// Enterprise-owned and never a ruleset bypass actor, whatever roles.json lists for its key slots.
			continue
		}
		reg, found, err := rt.d.Store.GetRegistration(ctx, d.reg.OwnerID, role)
		if err != nil {
			rt.alert(ctx, d, "ruleset_unreadable", nil)
			return
		}
		if found && reg.Status == "registered" {
			apps[reg.AppID] = true
		}
	}
	id := d.ev.RepositoryRuleset.ID
	var repoID int64
	perms := repoAdminReadPerms
	repo := d.ev.Repository.FullName
	if d.ev.Repository.ID != 0 {
		repoID = d.ev.Repository.ID
	} else {
		perms = orgAdminReadPerms
		repos, err := rt.d.Minter.InstallationRepos(ctx, d.reg.OwnerID, "org-admin")
		if err != nil {
			rt.alert(ctx, d, "ruleset_unreadable", nil)
			return
		}
		for _, r := range repos {
			if r.OwnerID == d.reg.OwnerID {
				repoID = r.ID
				break
			}
		}
	}
	if repoID == 0 || (d.ev.Repository.ID != 0 && !strings.EqualFold(strings.SplitN(repo, "/", 2)[0], login)) {
		rt.alert(ctx, d, "ruleset_unreadable", nil)
		return
	}
	token, release, err := rt.mint(ctx, d.reg.OwnerID, "org-admin", []int64{repoID}, perms)
	if err != nil {
		rt.alert(ctx, d, "ruleset_unreadable", nil)
		return
	}
	defer release()
	var actors []core.BypassActor
	if d.ev.Repository.ID != 0 {
		actors, err = rt.d.SCM.GetRepoRuleset(ctx, token, repo, id)
	} else {
		actors, err = rt.d.SCM.GetOrgRuleset(ctx, token, login, id)
	}
	if err != nil {
		rt.alert(ctx, d, "ruleset_unreadable", nil)
		return
	}
	for _, a := range actors {
		if a.ActorType == "OrganizationAdmin" || (a.ActorType == "Integration" && apps[a.ActorID]) {
			continue
		}
		rt.alert(ctx, d, "unexpected_bypass_actor", map[string]any{"actor_id": a.ActorID, "actor_type": a.ActorType})
	}
}

type protectedTarget struct {
	repoID       int64
	name, branch string
}

// protectedTargets lists every branch a rule of any role insists on protecting: protected_ref
// on, a literal branch ref (no glob) and listed repositories.
func protectedTargets(b *policy.Bundle) []protectedTarget {
	var out []protectedTarget
	for _, role := range slices.Sorted(maps.Keys(b.Policies)) {
		for _, rule := range b.Policies[role].Rules {
			if !rule.RequiresProtectedRef(role) || rule.Targets.Kind != policy.TargetListed {
				continue
			}
			ref := rule.Match.Ref
			if ref == "" {
				ref = "refs/heads/main"
			}
			branch, ok := strings.CutPrefix(ref, "refs/heads/")
			if !ok || branch == "" || strings.ContainsAny(branch, `*?[\`) {
				continue
			}
			for _, r := range rule.Targets.Repositories {
				t := protectedTarget{r.ID, r.Name, branch}
				if !slices.Contains(out, t) {
					out = append(out, t)
				}
			}
		}
	}
	return out
}

// protectionReaders are the roles whose App may read a repository's rules, in the order tried:
// org-admin is rarely installed on the repositories that matter most.
var protectionReaders = []string{"org-admin", "deploy-gate", "deps-approve", "deps-merge"}

var metadataReadPerms = core.Permissions{"metadata": "read"}

// checkProtection alerts for every protected branch the bundle depends on that no longer is.
// Repositories no role App can read, or whose lookup failed, give one alert for the event.
func (rt *Router) checkProtection(ctx context.Context, d delivery, b *policy.Bundle, login string) {
	installs := map[string][]core.Repo{}
	loaded := map[string]bool{}
	tokens := map[int64]string{}
	var unverifiable []int64
	for _, t := range protectedTargets(b) {
		if slices.Contains(unverifiable, t.repoID) {
			continue
		}
		token, have := tokens[t.repoID]
		for _, role := range protectionReaders {
			if have {
				break
			}
			if !loaded[role] {
				loaded[role] = true
				installs[role], _ = rt.d.Minter.InstallationRepos(ctx, d.reg.OwnerID, role)
			}
			if !slices.ContainsFunc(installs[role], func(r core.Repo) bool { return r.ID == t.repoID && r.OwnerID == d.reg.OwnerID }) {
				continue
			}
			tok, release, err := rt.mint(ctx, d.reg.OwnerID, role, []int64{t.repoID}, metadataReadPerms)
			if err != nil {
				continue
			}
			defer release()
			token, have = tok, true
			tokens[t.repoID] = tok
		}
		if !have {
			unverifiable = append(unverifiable, t.repoID)
			continue
		}
		protected, err := rt.d.SCM.RefProtected(ctx, token, login+"/"+t.name, t.branch)
		switch {
		case err != nil:
			unverifiable = append(unverifiable, t.repoID)
		case !protected:
			rt.alert(ctx, d, "protection_lost", map[string]any{"repository_id": t.repoID, "branch": t.branch})
		}
	}
	if len(unverifiable) > 0 {
		slices.Sort(unverifiable)
		rt.alert(ctx, d, "protection_unverifiable", map[string]any{"repository_ids": unverifiable})
	}
}

// checkInstallation alerts on a repository added to a role's App that the role's rules do not
// cover. The owner's policy repository is always an alert. The org-config and deploy repository
// IDs are not in the deployment config, so they are only caught when no rule allows the repository.
func (rt *Router) checkInstallation(ctx context.Context, d delivery, b *policy.Bundle, policyRepoID int64) {
	reg, found, err := rt.d.Store.GetRegistrationByAppID(ctx, d.ev.Installation.AppID)
	if err != nil || !found || reg.OwnerID != d.reg.OwnerID {
		rt.alert(ctx, d, "installation_unverifiable", nil)
		return
	}
	listedIDs := map[int64]bool{}
	anyRepo, emptyOK := false, false
	for _, rule := range b.Policies[reg.Role].Rules {
		switch rule.Targets.Kind {
		case policy.TargetListed:
			for _, r := range rule.Targets.Repositories {
				listedIDs[r.ID] = true
			}
		case policy.TargetEmptyRepository:
			emptyOK = true
		default:
			anyRepo = true
		}
	}
	for _, r := range d.ev.RepositoriesAdded {
		ok := policyRepoID == 0 || r.ID != policyRepoID
		if ok && !anyRepo && !listedIDs[r.ID] {
			ok = emptyOK && rt.repoIsEmpty(ctx, d, reg.Role, r.ID, r.FullName)
		}
		if !ok {
			rt.alert(ctx, d, "unexpected_installation_repository", map[string]any{"repository_id": r.ID, "role": reg.Role})
		}
	}
}

// repoIsEmpty is false when it cannot tell.
func (rt *Router) repoIsEmpty(ctx context.Context, d delivery, role string, id int64, fullName string) bool {
	token, release, err := rt.mint(ctx, d.reg.OwnerID, role, []int64{id}, core.Permissions{"contents": "read"})
	if err != nil {
		return false
	}
	defer release()
	empty, err := rt.d.SCM.RepoEmpty(ctx, token, fullName)
	return err == nil && empty
}
