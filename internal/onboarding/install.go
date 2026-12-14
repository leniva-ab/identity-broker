package onboarding

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

// ResultResponse is what the agent's done page shows after an imported result. It is empty when
// the broker installed the App itself or has nothing to ask the admin to install.
type ResultResponse struct {
	InstallURL   string
	Repositories []string
	// Note is extra text for the admin: where the names come from and what owner-repositories covers.
	Note string
}

var errNoTargets = errors.New("no install targets")

// installApp installs the App of role on its policy targets (SPEC §7 step 10, §8.2). With a
// usable installer it resolves the targets by ID against GitHub's list of accessible
// repositories and calls the enterprise API. Without one, or when that call fails, it returns
// the manual install path, but only when announce is set: a Promote has no page to show it on.
// A non-zero installationID is an installation the App already has.
func (s *Service) installApp(ctx context.Context, owner int64, role string, app core.Registration, installationID int64, announce bool) ResultResponse {
	bundle := s.d.Bundles[owner]
	if role == installerRole || bundle == nil || s.d.Config == nil {
		return ResultResponse{}
	}
	oc, ok := s.d.Config.Owner(owner)
	if !ok {
		return ResultResponse{}
	}
	control := policy.ControlIDs(bundle, oc.PolicyRepositoryID)
	detail := map[string]any{"event": "install", "app_id": app.AppID}

	instReg, state := s.usableInstaller(ctx, owner, bundle, oc)
	if state == installerUsable {
		detail["enterprise"], detail["org"] = bundle.Owner.Enterprise, oc.Login
		names, dropped, id, err := s.installVia(ctx, instReg, bundle, oc, role, app.ClientID, control, installationID)
		if len(dropped) > 0 {
			detail["dropped_ids"] = dropped
		}
		switch {
		case errors.Is(err, errNoTargets):
			detail["installer"], detail["repositories"] = "no targets", []string{}
			s.writeInstall(ctx, owner, role, "none", "", detail)
			return ResultResponse{}
		case err == nil:
			detail["installer"], detail["installation_id"], detail["repositories"] = "installed", id, names
			s.writeInstall(ctx, owner, role, "allow", "", detail)
			return ResultResponse{}
		}
		detail["installer"], detail["error_class"] = "failed", oplog.Class(err)
		resp := s.manualInstall(bundle, role, app, control)
		if announce {
			detail["install_url"] = resp.InstallURL
		}
		s.writeInstall(ctx, owner, role, "deny", core.ReasonSCMUnavailable, detail)
		return announced(resp, announce)
	}

	if state != installerAbsent {
		detail["installer"] = string(state)
	}
	if !announce {
		return ResultResponse{}
	}
	resp := s.manualInstall(bundle, role, app, control)
	if resp.InstallURL == "" {
		return resp
	}
	detail["event"], detail["install_url"], detail["repositories"], detail["note"] = "install_url", resp.InstallURL, resp.Repositories, resp.Note
	s.writeInstall(ctx, owner, role, "none", "", detail)
	return resp
}

func announced(r ResultResponse, announce bool) ResultResponse {
	if !announce {
		return ResultResponse{}
	}
	return r
}

type installerState string

const (
	installerUsable       installerState = "usable"
	installerAbsent       installerState = "absent"
	installerDisabled     installerState = "disabled"
	installerLookupFailed installerState = "lookup_failed"
)

// usableInstaller finds the owner's installer when it may be used: registered, in the bundle's
// policy, not in disabled_roles, with an enterprise and an organization owner.
func (s *Service) usableInstaller(ctx context.Context, owner int64, bundle *policy.Bundle, oc config.OwnerConfig) (core.Registration, installerState) {
	reg, found, err := s.d.Store.GetRegistration(ctx, owner, installerRole)
	if err != nil {
		oplog.Failure(s.d.Logger, "installer lookup failed", "", err)
		return core.Registration{}, installerLookupFailed
	}
	if !found || reg.Status != "registered" || bundle.Owner.Enterprise == "" || oc.Kind != "organization" {
		return core.Registration{}, installerAbsent
	}
	if _, ok := bundle.Policies[installerRole]; !ok || s.d.Config.RoleDisabled(installerRole) {
		return core.Registration{}, installerDisabled
	}
	return reg, installerUsable
}

// manualInstall is the install URL and what the bundle says the targets are. Without a listing the
// names are hints, and owner-repositories rules cover every repository but the control ones.
func (s *Service) manualInstall(bundle *policy.Bundle, role string, app core.Registration, control []int64) ResultResponse {
	targets, _ := policy.InstallTargets(bundle, role, nil, false, control)
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		names = append(names, t.Name)
	}
	all := policy.OwnerRepositoriesTargeted(bundle, role)
	if len(names) == 0 && !all {
		return ResultResponse{}
	}
	var notes []string
	if len(names) > 0 {
		notes = append(notes, "Repository names come from the policy bundle: verify them before installing.")
	}
	if all {
		hints := policy.BundleNames(bundle)
		var except []string
		for _, id := range control {
			if n := hints[id]; n != "" {
				except = append(except, n)
			} else {
				except = append(except, "repository ID "+strconv.FormatInt(id, 10))
			}
		}
		notes = append(notes, "A rule covers all repositories except: "+strings.Join(except, ", ")+".")
	}
	return ResultResponse{
		InstallURL:   strings.TrimRight(s.web(), "/") + "/apps/" + url.PathEscape(app.Slug) + "/installations/new",
		Repositories: names,
		Note:         strings.Join(notes, " "),
	}
}

// installVia mints the installer's enterprise token, resolves the targets by ID against the
// accessible repositories, makes the call and revokes the token. It returns the names installed
// and the target IDs it dropped because GitHub does not list them.
func (s *Service) installVia(ctx context.Context, installer core.Registration, bundle *policy.Bundle, oc config.OwnerConfig, role, clientID string, control []int64, installationID int64) (names []string, dropped []int64, id int64, err error) {
	if !policy.HasInstallTargets(bundle, role) {
		return nil, nil, 0, errNoTargets
	}
	enterprise, org := bundle.Owner.Enterprise, oc.Login
	jwt, err := core.BuildAppJWT(ctx, s.d.Custody, installer.KeyRef, installer.AppID, s.d.Now())
	if err != nil {
		return nil, nil, 0, err
	}
	entInst, err := s.d.SCM.FindEnterpriseInstallation(ctx, jwt, enterprise)
	if err != nil {
		return nil, nil, 0, err
	}
	tok, err := s.d.SCM.MintEnterpriseToken(ctx, jwt, entInst, policy.InstallerPermissions())
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := s.d.SCM.RevokeToken(rctx, tok.Value); err != nil {
			oplog.Failure(s.d.Logger, "installer token revoke failed", "", err)
		}
	}()
	repos, err := s.d.SCM.AccessibleRepos(ctx, tok.Value, enterprise, org)
	if err != nil {
		return nil, nil, 0, err
	}
	accessible := make([]policy.RepoRef, 0, len(repos))
	for _, r := range repos {
		accessible = append(accessible, policy.RepoRef{ID: r.ID, Name: r.Name})
	}
	targets, dropped := policy.InstallTargets(bundle, role, accessible, true, control)
	if len(targets) == 0 {
		return nil, dropped, 0, errNoTargets
	}
	names = make([]string, 0, len(targets))
	for _, t := range targets {
		names = append(names, t.Name)
	}
	if installationID != 0 {
		return names, dropped, installationID, s.d.SCM.AddRepos(ctx, tok.Value, enterprise, org, installationID, names)
	}
	id, err = s.d.SCM.InstallOnOrg(ctx, tok.Value, enterprise, org, clientID, names)
	return names, dropped, id, err
}

// writeInstall audits an install outcome. The registration is already committed, so a failed
// write is logged and does not undo it.
func (s *Service) writeInstall(ctx context.Context, owner int64, role, decision string, reason core.Reason, detail map[string]any) {
	rec := core.AuditRecord{
		ID: s.d.NewID(), Time: s.d.Now(), Kind: "onboarding", Decision: decision, Reason: string(reason),
		Role: role, OwnerID: owner, Detail: detail,
	}
	if b := s.d.Bundles[owner]; b != nil {
		rec.BundleSHA = "sha256:" + b.SHA256
	}
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		oplog.Failure(s.d.Logger, "install audit write failed", rec.ID, err)
	}
}
