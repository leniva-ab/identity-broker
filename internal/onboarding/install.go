package onboarding

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

// ResultResponse is what the agent's done page shows after an imported result. Both fields are
// empty when the broker installed the App itself or has nothing to ask the admin to install.
type ResultResponse struct {
	InstallURL   string
	Repositories []string
}

// installApp installs the App of role on its policy targets (SPEC §7 step 10, §8.2). With a
// registered installer and an enterprise it calls the enterprise API; otherwise, and when that
// call fails, it returns the manual install path, but only when announce is set: a Promote has
// no page to show it on. A non-zero installationID is an installation the App already has.
func (s *Service) installApp(ctx context.Context, owner int64, role string, app core.Registration, installationID int64, announce bool) ResultResponse {
	bundle := s.d.Bundles[owner]
	if role == installerRole || bundle == nil || s.d.Config == nil {
		return ResultResponse{}
	}
	oc, ok := s.d.Config.Owner(owner)
	if !ok {
		return ResultResponse{}
	}
	// No repository list is available to the broker, so owner-repositories rules resolve to
	// nothing here; the policy repository is a control repository either way.
	targets := policy.InstallTargets(bundle, role, nil, []int64{oc.PolicyRepositoryID})
	names := make([]string, 0, len(targets))
	for _, t := range targets {
		names = append(names, t.Name)
	}
	detail := map[string]any{"event": "install", "app_id": app.AppID, "repositories": names}

	instReg, found, err := s.d.Store.GetRegistration(ctx, owner, installerRole)
	if err != nil {
		oplog.Failure(s.d.Logger, "installer lookup failed", "", err)
	}
	ent := bundle.Owner.Enterprise
	tried := false
	if err == nil && found && instReg.Status == "registered" && ent != "" && oc.Kind == "organization" {
		detail["enterprise"], detail["org"] = ent, oc.Login
		if len(names) == 0 {
			detail["installer"] = "no targets"
			s.writeInstall(ctx, owner, role, "none", "", detail)
			return ResultResponse{}
		}
		id, err := s.installVia(ctx, instReg, ent, oc.Login, app.ClientID, names, installationID)
		if err == nil {
			detail["installer"], detail["installation_id"] = "installed", id
			s.writeInstall(ctx, owner, role, "allow", "", detail)
			return ResultResponse{}
		}
		tried = true
		detail["installer"], detail["error_class"] = "failed", oplog.Class(err)
		s.writeInstall(ctx, owner, role, "deny", core.ReasonSCMUnavailable, detail)
	}

	// The manual path needs a page to show it on and at least one repository to name.
	if !announce || len(names) == 0 {
		return ResultResponse{}
	}
	u := strings.TrimRight(s.web(), "/") + "/apps/" + url.PathEscape(app.Slug) + "/installations/new"
	if !tried {
		detail["event"], detail["install_url"] = "install_url", u
		s.writeInstall(ctx, owner, role, "none", "", detail)
	}
	return ResultResponse{InstallURL: u, Repositories: names}
}

// installVia mints the installer's enterprise token, makes the call and revokes the token.
func (s *Service) installVia(ctx context.Context, installer core.Registration, enterprise, org, clientID string, names []string, installationID int64) (int64, error) {
	jwt, err := core.BuildAppJWT(ctx, s.d.Custody, installer.KeyRef, installer.AppID, s.d.Now())
	if err != nil {
		return 0, err
	}
	entInst, err := s.d.SCM.FindEnterpriseInstallation(ctx, jwt, enterprise)
	if err != nil {
		return 0, err
	}
	tok, err := s.d.SCM.MintEnterpriseToken(ctx, jwt, entInst, policy.InstallerPermissions())
	if err != nil {
		return 0, err
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		if err := s.d.SCM.RevokeToken(rctx, tok.Value); err != nil {
			oplog.Failure(s.d.Logger, "installer token revoke failed", "", err)
		}
	}()
	if installationID != 0 {
		return installationID, s.d.SCM.AddRepos(ctx, tok.Value, enterprise, org, installationID, names)
	}
	return s.d.SCM.InstallOnOrg(ctx, tok.Value, enterprise, org, clientID, names)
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
