// Package exchange turns a CI job's OIDC token into a scoped installation token (SPEC §4.1).
package exchange

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	cacheTTL = 15 * time.Minute
	// refreshEvery limits how often a cache miss may refetch one installation.
	refreshEvery = 30 * time.Second
	// maxJTILen bounds what a token can make the replay store keep.
	maxJTILen = 256
)

// Deps are the collaborators of a Service. Now and NewID default to the wall clock and random IDs.
type Deps struct {
	Verifier core.IdentityVerifier
	Bundles  map[int64]*policy.Bundle
	Config   *config.Config
	Custody  core.KeyCustody
	Store    core.StateStore
	Audit    core.AuditLog
	SCM      core.SCM
	Now      func() time.Time
	NewID    func() string
	// Logger takes operational log lines; nil drops them.
	Logger *slog.Logger
}

// cacheKey includes the App ID: after a rotation the new App has its own installation.
type cacheKey struct {
	owner int64
	role  string
	appID int64
}

type cacheEntry struct {
	installationID int64
	repos          []core.Repo
	expires        time.Time
	// refreshed is when a cache miss last refetched this entry; zero if it never did.
	refreshed time.Time
}

// Service performs token exchanges.
type Service struct {
	d     Deps
	mu    sync.Mutex
	cache map[cacheKey]cacheEntry
}

// New returns a Service.
func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.NewID == nil {
		d.NewID = randomID
	}
	d.Logger = oplog.Or(d.Logger)
	return &Service{d: d, cache: map[cacheKey]cacheEntry{}}
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// internalRoles are the roles the broker may mint for itself, outside a workflow request.
var internalRoles = map[string]bool{"deps-approve": true, "deps-merge": true, "deploy-gate": true, "org-admin": true}

var permLevel = map[string]int{"read": 1, "write": 2, "admin": 3}

// Exchange verifies rawOIDC and mints a token for req, denying on the first failed step.
func (s *Service) Exchange(ctx context.Context, rawOIDC string, req core.TokenRequest) (core.TokenResult, *core.BrokerError) {
	var claims core.Claims
	var owner int64
	var cl map[string]any
	deny := func(be *core.BrokerError) (core.TokenResult, *core.BrokerError) {
		be.AuditID = s.auditDeny(ctx, be, req.Role, owner, cl)
		return core.TokenResult{}, be
	}

	claims, err := s.d.Verifier.Verify(ctx, rawOIDC)
	if err != nil {
		var be *core.BrokerError
		if errors.As(err, &be) {
			c := *be
			return deny(&c)
		}
		return deny(core.Deny(401, core.ReasonOIDCInvalid).WithErr(err))
	}
	owner, cl = claims.RepositoryOwnerID, claimSubset(claims)
	if len(claims.JTI) > maxJTILen {
		return deny(core.Deny(401, core.ReasonOIDCInvalid))
	}

	bundle := s.d.Bundles[claims.RepositoryOwnerID]
	if s.d.Config == nil || bundle == nil {
		return deny(core.Deny(403, core.ReasonOwnerNotTrusted))
	}
	if _, ok := s.d.Config.Owner(claims.RepositoryOwnerID); !ok {
		return deny(core.Deny(403, core.ReasonOwnerNotTrusted))
	}
	if !slices.Contains(policy.Roles, req.Role) {
		return deny(core.Deny(400, core.ReasonUnknownRole))
	}
	if s.d.Config.RoleDisabled(req.Role) {
		return deny(core.Deny(400, core.ReasonRoleDisabled))
	}

	fresh, err := s.d.Store.Reserve(ctx, "jti", req.Role+"/"+claims.JTI, claims.ExpiresAt)
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !fresh {
		return deny(core.Deny(401, core.ReasonOIDCReplay))
	}

	now := s.d.Now()
	rule, be := bundle.Evaluate(claims, req, now)
	if be != nil {
		return deny(be)
	}

	reg, found, err := s.d.Store.GetRegistration(ctx, claims.RepositoryOwnerID, req.Role)
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !found || reg.Status != "registered" {
		be := core.Deny(403, core.ReasonNoMatchingRule)
		be.Matcher = "registration"
		return deny(be)
	}

	var appJWT string
	jwt := func() (string, *core.BrokerError) {
		if appJWT != "" {
			return appJWT, nil
		}
		j, err := core.BuildAppJWT(ctx, s.d.Custody, reg.KeyRef, reg.AppID, now)
		if err != nil {
			return "", unavailable(err, core.ReasonKMSUnavailable)
		}
		appJWT = j
		return j, nil
	}

	var (
		tok   core.Token
		perms core.Permissions
		ids   []int64
		names []string
	)
	if req.Role == policy.RoleInstaller {
		perms, tok, be = s.mintInstaller(ctx, bundle, rule, req, jwt)
	} else {
		perms, tok, ids, names, be = s.mintRepositoryToken(ctx, bundle, rule, claims, req, reg, now, jwt)
	}
	if be != nil {
		return deny(be)
	}

	sum := sha256.Sum256([]byte(tok.Value))
	rec := core.AuditRecord{
		ID: s.d.NewID(), Time: now, Kind: "token", Decision: "allow", Role: req.Role,
		OwnerID: claims.RepositoryOwnerID, Claims: cl, RepositoryIDs: ids, Permissions: perms,
		BundleSHA: "sha256:" + bundle.SHA256, TokenSHA256: hex.EncodeToString(sum[:]),
	}
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		// The caller may already be gone; the token must still die.
		s.revoke(ctx, rec.ID, tok.Value)
		// The attempted ID is the reference operators search for, though the write failed.
		ae := core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
		ae.AuditID = rec.ID
		oplog.Deny(s.d.Logger, rec.ID, ae, req.Role, claims.RepositoryOwnerID)
		return core.TokenResult{}, ae
	}
	return core.TokenResult{
		Token: tok.Value, ExpiresAt: tok.ExpiresAt, Repositories: names, Permissions: perms,
		PolicyBundle: rec.BundleSHA, AuditID: rec.ID,
	}, nil
}

func (s *Service) auditDeny(ctx context.Context, be *core.BrokerError, role string, owner int64, cl map[string]any) string {
	id := s.d.NewID()
	if err := s.d.Audit.Write(ctx, core.AuditRecord{
		ID: id, Time: s.d.Now(), Kind: "deny", Decision: "deny", Reason: string(be.Reason),
		Matcher: be.Matcher, Role: role, OwnerID: owner, Claims: cl,
	}); err != nil {
		oplog.Failure(s.d.Logger, "deny audit write failed", id, err)
	}
	oplog.Deny(s.d.Logger, id, be, role, owner)
	return id
}

// revoke kills a token the broker will not hand out and logs a failure; the token dies on its
// own expiry otherwise.
func (s *Service) revoke(ctx context.Context, auditID, token string) {
	if err := s.d.SCM.RevokeToken(context.WithoutCancel(ctx), token); err != nil {
		oplog.Failure(s.d.Logger, "token revoke failed", auditID, err)
	}
}

// unavailable passes an adapter's own BrokerError through and fails every other error closed.
func unavailable(err error, r core.Reason) *core.BrokerError {
	var be *core.BrokerError
	if errors.As(err, &be) {
		c := *be
		return &c
	}
	return core.Deny(503, r).WithErr(err)
}

// installation returns the cached entry of reg's App, or fetches it. fresh is true when this
// call fetched it, so the caller need not refresh it again on a miss.
func (s *Service) installation(ctx context.Context, reg core.Registration, now time.Time,
	jwt func() (string, *core.BrokerError)) (e cacheEntry, fresh bool, be *core.BrokerError) {
	k := cacheKey{reg.OwnerID, reg.Role, reg.AppID}
	s.mu.Lock()
	e, ok := s.cache[k]
	s.mu.Unlock()
	if ok && now.Before(e.expires) {
		return e, false, nil
	}
	e, be = s.fetchInstallation(ctx, k, cacheEntry{}, now, jwt)
	return e, true, be
}

// refreshOnMiss refetches the installation's repositories when a wanted repository is not in
// the cached list, at most once per refreshEvery per key; otherwise it returns e unchanged.
func (s *Service) refreshOnMiss(ctx context.Context, reg core.Registration, e cacheEntry, now time.Time,
	jwt func() (string, *core.BrokerError)) (cacheEntry, *core.BrokerError) {
	if !e.refreshed.IsZero() && now.Sub(e.refreshed) < refreshEvery {
		return e, nil
	}
	return s.fetchInstallation(ctx, cacheKey{reg.OwnerID, reg.Role, reg.AppID}, e, now, jwt)
}

// fetchInstallation reads the installation and its repositories. old is the entry a miss is
// replacing; its refresh time moves forward even when the new list is the same.
func (s *Service) fetchInstallation(ctx context.Context, k cacheKey, old cacheEntry, now time.Time,
	jwt func() (string, *core.BrokerError)) (cacheEntry, *core.BrokerError) {
	j, be := jwt()
	if be != nil {
		return cacheEntry{}, be
	}
	id, err := s.d.SCM.FindInstallation(ctx, j, k.owner)
	if err != nil {
		return cacheEntry{}, unavailable(err, core.ReasonSCMUnavailable)
	}
	repos, err := s.d.SCM.InstallationRepos(ctx, j, id)
	if err != nil {
		return cacheEntry{}, unavailable(err, core.ReasonSCMUnavailable)
	}
	e := cacheEntry{installationID: id, repos: repos, expires: now.Add(cacheTTL)}
	if old.installationID != 0 {
		e.refreshed = now
	}
	s.mu.Lock()
	s.cache[k] = e
	s.mu.Unlock()
	return e, nil
}

// missesRepos reports whether a repository the request needs is absent from the cached list:
// a requested name, or the caller's own repository when the rule defaults to it.
func missesRepos(rule *policy.Rule, c core.Claims, req core.TokenRequest, e cacheEntry) bool {
	byID := map[int64]bool{}
	byName := map[string]bool{}
	for _, r := range e.repos {
		byID[r.ID] = true
		byName[strings.ToLower(r.Name)] = true
	}
	for _, n := range req.Repositories {
		if !byName[strings.ToLower(n)] {
			return true
		}
	}
	if len(req.Repositories) > 0 {
		return false
	}
	switch rule.Targets.Kind {
	case "same-repository", "owner-repositories":
		return !byID[c.RepositoryID]
	case "listed":
		for _, r := range rule.Targets.Repositories {
			if !byID[r.ID] {
				return true
			}
		}
	}
	return false
}

// resolvePermissions defaults to the rule's permissions and holds the result to the role's manifest.
func resolvePermissions(req core.TokenRequest, rule *policy.Rule, b *policy.Bundle) (core.Permissions, *core.BrokerError) {
	src := rule.Permissions
	if len(req.Permissions) > 0 {
		src = req.Permissions
	}
	manifest, ok := b.Manifests[req.Role]
	if !ok || len(src) == 0 {
		return nil, core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	out := make(core.Permissions, len(src))
	for name, lvl := range src {
		have, known := manifest.DefaultPermissions[name]
		if permLevel[lvl] == 0 || !known || permLevel[lvl] > permLevel[have] {
			return nil, core.Deny(403, core.ReasonScopeExceedsPolicy)
		}
		out[name] = lvl
	}
	return out, nil
}

func (s *Service) resolveRepos(ctx context.Context, rule *policy.Rule, c core.Claims, req core.TokenRequest,
	e cacheEntry, jwt func() (string, *core.BrokerError)) ([]core.Repo, *core.BrokerError) {
	exceeds := core.Deny(403, core.ReasonScopeExceedsPolicy)
	byID := map[int64]core.Repo{}
	byName := map[string]core.Repo{}
	for _, r := range e.repos {
		byID[r.ID] = r
		byName[strings.ToLower(r.Name)] = r
	}

	var requested []core.Repo
	seen := map[int64]bool{}
	for _, n := range req.Repositories {
		r, ok := byName[strings.ToLower(n)]
		if !ok {
			return nil, exceeds
		}
		if !seen[r.ID] {
			seen[r.ID] = true
			requested = append(requested, r)
		}
	}

	var out []core.Repo
	switch rule.Targets.Kind {
	case "same-repository":
		for _, r := range requested {
			if r.ID != c.RepositoryID {
				return nil, exceeds
			}
		}
		out = requested
		if len(out) == 0 {
			out = []core.Repo{byID[c.RepositoryID]}
		}
	case "listed":
		listed := map[int64]bool{}
		for _, r := range rule.Targets.Repositories {
			listed[r.ID] = true
		}
		for _, r := range requested {
			if !listed[r.ID] {
				return nil, exceeds
			}
		}
		out = requested
		if len(out) == 0 {
			for _, r := range rule.Targets.Repositories {
				if repo, ok := byID[r.ID]; ok {
					out = append(out, repo)
				}
			}
		}
	case "owner-repositories":
		out = requested
		if len(out) == 0 {
			out = []core.Repo{byID[c.RepositoryID]}
		}
	case "empty-repository":
		if len(req.Repositories) != 1 || len(requested) != 1 {
			return nil, exceeds
		}
		out = requested
		empty, be := s.repoEmpty(ctx, e.installationID, out[0], jwt)
		if be != nil {
			return nil, be
		}
		if !empty {
			return nil, exceeds
		}
	default:
		return nil, exceeds
	}

	if len(out) == 0 {
		return nil, exceeds
	}
	for _, r := range out {
		// A zero Repo is a caller repository missing from the installation.
		if r.ID == 0 || r.OwnerID != c.RepositoryOwnerID {
			return nil, exceeds
		}
		if _, ok := byID[r.ID]; !ok {
			return nil, exceeds
		}
	}
	return out, nil
}

// repoEmpty checks emptiness with a short-lived read token that is revoked straight away.
func (s *Service) repoEmpty(ctx context.Context, installationID int64, r core.Repo,
	jwt func() (string, *core.BrokerError)) (bool, *core.BrokerError) {
	j, be := jwt()
	if be != nil {
		return false, be
	}
	probe, err := s.d.SCM.MintToken(ctx, j, installationID, []int64{r.ID}, core.Permissions{"contents": "read"})
	if err != nil {
		return false, unavailable(err, core.ReasonSCMUnavailable)
	}
	defer s.revoke(ctx, "", probe.Value)
	empty, err := s.d.SCM.RepoEmpty(ctx, probe.Value, r.FullName)
	if err != nil {
		return false, unavailable(err, core.ReasonSCMUnavailable)
	}
	return empty, nil
}

func claimSubset(c core.Claims) map[string]any {
	return map[string]any{
		"repository": c.Repository, "repository_id": c.RepositoryID, "repository_owner_id": c.RepositoryOwnerID,
		"ref": c.Ref, "sha": c.SHA, "run_id": c.RunID, "run_attempt": c.RunAttempt,
		"actor": c.Actor, "actor_id": c.ActorID, "job_workflow_ref": c.JobWorkflowRef,
		"job_workflow_sha": c.JobWorkflowSHA, "event_name": c.EventName, "environment": c.Environment,
		"runner_environment": c.RunnerEnvironment, "jti": c.JTI,
	}
}

// InstallationRepos lists the repositories of an owner's installation of an in-broker role's App.
func (s *Service) InstallationRepos(ctx context.Context, ownerID int64, role string) ([]core.Repo, error) {
	if !internalRoles[role] {
		return nil, core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	reg, found, err := s.d.Store.GetRegistration(ctx, ownerID, role)
	if err != nil {
		return nil, unavailable(err, core.ReasonStoreUnavailable)
	}
	if !found || reg.Status != "registered" {
		return nil, core.Deny(403, core.ReasonNoMatchingRule)
	}
	now := s.d.Now()
	entry, _, be := s.installation(ctx, reg, now, func() (string, *core.BrokerError) {
		j, err := core.BuildAppJWT(ctx, s.d.Custody, reg.KeyRef, reg.AppID, now)
		if err != nil {
			return "", unavailable(err, core.ReasonKMSUnavailable)
		}
		return j, nil
	})
	if be != nil {
		return nil, be
	}
	return slices.Clone(entry.repos), nil
}

// MintInternal mints a token for the broker's own webhook jobs: no OIDC and no rule, but the
// same registration, installation, KMS-signed JWT and audit path as Exchange. The caller
// revokes the token. It needs exactly one repository and permissions inside the role's manifest.
func (s *Service) MintInternal(ctx context.Context, ownerID int64, role string, repoIDs []int64,
	perms core.Permissions) (core.Token, error) {
	if len(repoIDs) != 1 || len(perms) == 0 || !internalRoles[role] {
		return core.Token{}, core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	if role == "org-admin" {
		// The guardrail only reads; a write token for org-admin never leaves the exchange path.
		for _, lvl := range perms {
			if lvl != "read" {
				return core.Token{}, core.Deny(403, core.ReasonScopeExceedsPolicy)
			}
		}
	}
	bundle := s.d.Bundles[ownerID]
	if s.d.Config == nil || bundle == nil {
		return core.Token{}, core.Deny(403, core.ReasonOwnerNotTrusted)
	}
	if _, ok := s.d.Config.Owner(ownerID); !ok {
		return core.Token{}, core.Deny(403, core.ReasonOwnerNotTrusted)
	}
	if s.d.Config.RoleDisabled(role) {
		return core.Token{}, core.Deny(400, core.ReasonRoleDisabled)
	}
	manifest, ok := bundle.Manifests[role]
	if !ok {
		return core.Token{}, core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	for name, lvl := range perms {
		have, known := manifest.DefaultPermissions[name]
		if permLevel[lvl] == 0 || !known || permLevel[lvl] > permLevel[have] {
			return core.Token{}, core.Deny(403, core.ReasonScopeExceedsPolicy)
		}
	}

	reg, found, err := s.d.Store.GetRegistration(ctx, ownerID, role)
	if err != nil {
		return core.Token{}, unavailable(err, core.ReasonStoreUnavailable)
	}
	if !found || reg.Status != "registered" {
		return core.Token{}, core.Deny(403, core.ReasonNoMatchingRule)
	}

	now := s.d.Now()
	var appJWT string
	jwt := func() (string, *core.BrokerError) {
		if appJWT != "" {
			return appJWT, nil
		}
		j, err := core.BuildAppJWT(ctx, s.d.Custody, reg.KeyRef, reg.AppID, now)
		if err != nil {
			return "", unavailable(err, core.ReasonKMSUnavailable)
		}
		appJWT = j
		return j, nil
	}
	entry, fresh, be := s.installation(ctx, reg, now, jwt)
	if be != nil {
		return core.Token{}, be
	}
	inInstall := func(e cacheEntry) bool {
		for _, r := range e.repos {
			if r.ID == repoIDs[0] && r.OwnerID == ownerID {
				return true
			}
		}
		return false
	}
	if !fresh && !inInstall(entry) {
		if entry, be = s.refreshOnMiss(ctx, reg, entry, now, jwt); be != nil {
			return core.Token{}, be
		}
	}
	if !inInstall(entry) {
		return core.Token{}, core.Deny(403, core.ReasonScopeExceedsPolicy)
	}
	j, be := jwt()
	if be != nil {
		return core.Token{}, be
	}
	tok, err := s.d.SCM.MintToken(ctx, j, entry.installationID, repoIDs, perms)
	if err != nil {
		return core.Token{}, unavailable(err, core.ReasonSCMUnavailable)
	}

	sum := sha256.Sum256([]byte(tok.Value))
	rec := core.AuditRecord{
		ID: s.d.NewID(), Time: now, Kind: "token", Decision: "allow", Role: role, OwnerID: ownerID,
		RepositoryIDs: slices.Clone(repoIDs), Permissions: perms, BundleSHA: "sha256:" + bundle.SHA256,
		TokenSHA256: hex.EncodeToString(sum[:]), Detail: map[string]any{"source": "webhook"},
	}
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		s.revoke(ctx, rec.ID, tok.Value)
		oplog.Failure(s.d.Logger, "internal mint audit write failed", rec.ID, err, "role", role, "owner_id", ownerID)
		return core.Token{}, core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
	}
	return tok, nil
}

// mintRepositoryToken mints the token of every role but the installer, on the repositories the rule targets.
func (s *Service) mintRepositoryToken(ctx context.Context, bundle *policy.Bundle, rule *policy.Rule, claims core.Claims,
	req core.TokenRequest, reg core.Registration, now time.Time, jwt func() (string, *core.BrokerError),
) (perms core.Permissions, tok core.Token, ids []int64, names []string, be *core.BrokerError) {
	entry, fresh, be := s.installation(ctx, reg, now, jwt)
	if be != nil {
		return nil, tok, nil, nil, be
	}
	if !fresh && missesRepos(rule, claims, req, entry) {
		if entry, be = s.refreshOnMiss(ctx, reg, entry, now, jwt); be != nil {
			return nil, tok, nil, nil, be
		}
	}
	perms, be = resolvePermissions(req, rule, bundle)
	if be != nil {
		return nil, tok, nil, nil, be
	}
	repos, be := s.resolveRepos(ctx, rule, claims, req, entry, jwt)
	if be != nil {
		return nil, tok, nil, nil, be
	}

	ids = make([]int64, len(repos))
	names = make([]string, len(repos))
	for i, r := range repos {
		ids[i], names[i] = r.ID, r.Name
	}
	slices.Sort(ids)
	slices.Sort(names)

	j, be := jwt()
	if be != nil {
		return nil, tok, nil, nil, be
	}
	tok, err := s.d.SCM.MintToken(ctx, j, entry.installationID, ids, perms)
	if err != nil {
		return nil, tok, nil, nil, unavailable(err, core.ReasonSCMUnavailable)
	}
	return perms, tok, ids, names, nil
}

// mintInstaller mints on the owner's enterprise installation, without repositories, and only the
// two enterprise permissions the rule grants (SPEC §8.2).
func (s *Service) mintInstaller(ctx context.Context, bundle *policy.Bundle, rule *policy.Rule, req core.TokenRequest,
	jwt func() (string, *core.BrokerError),
) (core.Permissions, core.Token, *core.BrokerError) {
	exceeds := core.Deny(403, core.ReasonScopeExceedsPolicy)
	if bundle.Owner.Enterprise == "" {
		be := core.Deny(403, core.ReasonNoMatchingRule)
		be.Matcher = "enterprise"
		return nil, core.Token{}, be
	}
	if len(req.Repositories) > 0 || rule.Targets.Kind != policy.TargetEnterprise {
		return nil, core.Token{}, exceeds
	}
	ceiling := policy.InstallerPermissions()
	src := rule.Permissions
	if len(req.Permissions) > 0 {
		src = req.Permissions
	}
	if len(src) == 0 {
		return nil, core.Token{}, exceeds
	}
	perms := make(core.Permissions, len(src))
	for name, lvl := range src {
		have, known := ceiling[name]
		if permLevel[lvl] == 0 || !known || permLevel[lvl] > permLevel[have] || permLevel[lvl] > permLevel[rule.Permissions[name]] {
			return nil, core.Token{}, exceeds
		}
		perms[name] = lvl
	}
	j, be := jwt()
	if be != nil {
		return nil, core.Token{}, be
	}
	id, err := s.d.SCM.FindEnterpriseInstallation(ctx, j, bundle.Owner.Enterprise)
	if errors.Is(err, core.ErrNotFound) {
		d := core.Deny(400, core.ReasonBadRequest).WithErr(err)
		d.Matcher = "installation"
		return nil, core.Token{}, d
	}
	if err != nil {
		return nil, core.Token{}, unavailable(err, core.ReasonSCMUnavailable)
	}
	tok, err := s.d.SCM.MintEnterpriseToken(ctx, j, id, perms)
	if err != nil {
		return nil, core.Token{}, unavailable(err, core.ReasonSCMUnavailable)
	}
	return perms, tok, nil
}
