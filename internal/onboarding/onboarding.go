// Package onboarding creates GitHub Apps through the manifest flow and verifies what the
// owner's onboarding agent reports; the key never reaches the broker (SPEC §7).
package onboarding

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	stateTTL   = 10 * time.Minute
	defaultWeb = "https://github.com"
	nextSuffix = "-next"
	// slotKind namespaces the reservations that serialise results into one custody slot.
	slotKind = "onboarding-slot"
	// installerRole is the enterprise-owned App whose key the owner uploads instead of a manifest flow.
	installerRole = "installer"
	// claimedPrefix namespaces the states a claim moved aside until their one result.
	claimedPrefix = "claimed/"
	// maxJTILen bounds what a token can make the replay store keep.
	maxJTILen = 256
)

// Custody is what the broker may do with a key slot: look at it and sign with its key. It has no
// import, so the broker cannot put a key into custody (SPEC §7).
type Custody interface {
	core.KeySigner
	Describe(ctx context.Context, keyRef string) (core.KeyState, error)
}

// Deps are the collaborators of a Service. Now and NewID default to the wall clock and random IDs.
type Deps struct {
	Verifier core.IdentityVerifier
	// Agent verifies the cloud identity of the owner's onboarding agent; nil refuses every agent.
	Agent   agentid.Verifier
	Bundles map[int64]*policy.Bundle
	Config  *config.Config
	Custody Custody
	Store   core.StateStore
	Audit   core.AuditLog
	SCM     core.SCM
	Now     func() time.Time
	NewID   func() string
	// Logger takes operational log lines; nil drops them.
	Logger *slog.Logger
}

// Service runs the onboarding flow.
type Service struct{ d Deps }

// New returns a Service.
func New(d Deps) *Service {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.NewID == nil {
		d.NewID = randomID
	}
	d.Logger = oplog.Or(d.Logger)
	return &Service{d: d}
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Service) web() string {
	if s.d.Config != nil && s.d.Config.GitHubWeb != "" {
		return s.d.Config.GitHubWeb
	}
	return defaultWeb
}

// PageCSP is the Content-Security-Policy of the page Page returns.
func (s *Service) PageCSP() string { return pageCSP(s.web()) }

func (s *Service) publicURL() string { return strings.TrimRight(s.d.Config.PublicURL, "/") }

// caller is a request that passed the checks Start and Promote share.
type caller struct {
	claims core.Claims
	oc     config.OwnerConfig
	bundle *policy.Bundle
	cl     map[string]any
}

// authorize verifies rawOIDC against the owner's onboarding anchor and reserves its jti. On a
// denial the returned error carries the audit ID.
func (s *Service) authorize(ctx context.Context, rawOIDC, role string) (caller, *core.BrokerError) {
	var owner int64
	var cl map[string]any
	deny := func(be *core.BrokerError) (caller, *core.BrokerError) {
		be.AuditID = s.auditDeny(ctx, be, role, owner, cl)
		return caller{}, be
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

	bundle := s.d.Bundles[owner]
	var oc config.OwnerConfig
	var ok bool
	if s.d.Config != nil {
		oc, ok = s.d.Config.Owner(owner)
	}
	if !ok || bundle == nil {
		return deny(core.Deny(403, core.ReasonOwnerNotTrusted))
	}
	if _, _, ok := expectedApp(bundle, role); !ok {
		return deny(core.Deny(400, core.ReasonUnknownRole))
	}
	if s.d.Config.RoleDisabled(role) {
		return deny(core.Deny(400, core.ReasonRoleDisabled))
	}
	if matcher := anchorMatches(oc, claims); matcher != "" {
		be := core.Deny(403, core.ReasonNoMatchingRule)
		be.Matcher = matcher
		return deny(be)
	}

	fresh, err := s.d.Store.Reserve(ctx, "jti", "onboarding/"+claims.JTI, claims.ExpiresAt)
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !fresh {
		return deny(core.Deny(401, core.ReasonOIDCReplay))
	}
	return caller{claims: claims, oc: oc, bundle: bundle, cl: cl}, nil
}

// Start verifies the caller against the owner's onboarding anchor and returns the page URL.
func (s *Service) Start(ctx context.Context, rawOIDC, role string, rotate bool) (string, *core.BrokerError) {
	c, be := s.authorize(ctx, rawOIDC, role)
	if be != nil {
		return "", be
	}
	owner := c.claims.RepositoryOwnerID
	deny := func(be *core.BrokerError) (string, *core.BrokerError) {
		be.AuditID = s.auditDeny(ctx, be, role, owner, c.cl)
		return "", be
	}
	agent := c.bundle.Owner.OnboardingAgent
	if agent == nil {
		be := core.Deny(400, core.ReasonBadRequest)
		be.Matcher = "agent"
		return deny(be)
	}

	if role == installerRole && c.bundle.Owner.Enterprise == "" {
		be := core.Deny(400, core.ReasonBadRequest)
		be.Matcher = "enterprise"
		return deny(be)
	}

	keyRef, be := s.chooseKeyRef(ctx, c.bundle, owner, role, rotate)
	if be != nil {
		return deny(be)
	}

	state, err := newState()
	if err != nil {
		return deny(core.Deny(503, core.ReasonStoreUnavailable).WithErr(err))
	}
	now := s.d.Now()
	if err := s.d.Store.PutOnboardingState(ctx, core.OnboardingState{
		State: state, OwnerID: owner, OwnerLogin: c.oc.Login, Role: role, Rotate: rotate,
		KeyRef: keyRef, ExpiresAt: now.Add(stateTTL),
	}); err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}

	rec := core.AuditRecord{
		ID: s.d.NewID(), Time: now, Kind: "onboarding", Decision: "allow", Role: role,
		OwnerID: owner, Claims: c.cl, BundleSHA: "sha256:" + c.bundle.SHA256,
		Detail: map[string]any{"event": "start", "key_ref": keyRef, "rotate": rotate},
	}
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		ae := core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
		ae.AuditID = rec.ID
		return "", ae
	}
	if role == installerRole {
		// The enterprise-owned installer App is created by hand; its key goes to the agent's import page.
		return strings.TrimRight(agent.URL, "/") + "/import?state=" + url.QueryEscape(state), nil
	}
	return s.publicURL() + "/v1/apps/onboarding/" + state, nil
}

// Promote makes the App a rotation created the live App of its role, once the owner's admin
// installed it. Until then the old App keeps serving exchanges and webhooks.
func (s *Service) Promote(ctx context.Context, rawOIDC, role string) *core.BrokerError {
	c, be := s.authorize(ctx, rawOIDC, role)
	if be != nil {
		return be
	}
	owner := c.claims.RepositoryOwnerID
	deny := func(be *core.BrokerError) *core.BrokerError {
		be.AuditID = s.auditDeny(ctx, be, role, owner, c.cl)
		return be
	}
	missing := func(matcher string) *core.BrokerError {
		be := core.Deny(400, core.ReasonBadRequest)
		be.Matcher = matcher
		return be
	}

	pending, found, err := s.d.Store.GetRegistration(ctx, owner, core.PendingRole(role))
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !found || pending.Status != "pending" {
		return deny(missing("pending"))
	}

	now := s.d.Now()
	jwt, err := core.BuildAppJWT(ctx, s.d.Custody, pending.KeyRef, pending.AppID, now)
	if err != nil {
		return deny(unavailable(err, core.ReasonKMSUnavailable))
	}
	var installationID int64
	if role == installerRole {
		// The installer App is installed on the enterprise account, not on the org.
		if c.bundle.Owner.Enterprise == "" {
			return deny(missing("enterprise"))
		}
		installationID, err = s.d.SCM.FindEnterpriseInstallation(ctx, jwt, c.bundle.Owner.Enterprise)
		if errors.Is(err, core.ErrNotFound) {
			return deny(missing("installation"))
		}
	} else {
		installationID, err = s.d.SCM.FindInstallation(ctx, jwt, owner)
		var ie *core.BrokerError
		if errors.As(err, &ie) && ie.Reason == core.ReasonOwnerNotTrusted {
			return deny(missing("installation"))
		}
	}
	if err != nil {
		return deny(unavailable(err, core.ReasonSCMUnavailable))
	}

	// The pending entry holds the App ID, and the live entry cannot take it while it does.
	if err := s.d.Store.DeleteRegistration(ctx, owner, core.PendingRole(role)); err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	live := pending
	live.Role, live.Status = role, "registered"
	if err := s.d.Store.PutRegistration(ctx, live); err != nil {
		// Put the pending entry back so the promotion can be retried.
		_ = s.d.Store.PutRegistration(context.WithoutCancel(ctx), pending)
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}

	// The admin installed the App on some repositories; the installer makes sure every target is on it.
	s.installApp(ctx, owner, role, live, installationID, false)
	rec := core.AuditRecord{
		ID: s.d.NewID(), Time: now, Kind: "onboarding", Decision: "allow", Role: role,
		OwnerID: owner, Claims: c.cl, BundleSHA: "sha256:" + c.bundle.SHA256,
		Detail: map[string]any{"event": "promote", "app_id": live.AppID, "key_ref": live.KeyRef},
	}
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		ae := core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
		ae.AuditID = rec.ID
		return ae
	}
	return nil
}

// anchorMatches returns "" when the claims satisfy the owner's anchor, else the failed matcher.
// A configured actor_id is always enforced; without one the ref must be protected. The policy
// repo's main cannot be protected on GitHub Free, so any writer could otherwise start an onboarding.
func anchorMatches(oc config.OwnerConfig, c core.Claims) string {
	a := oc.Onboarding
	if c.RepositoryID != oc.PolicyRepositoryID || a.WorkflowRef == "" || c.JobWorkflowRef != a.WorkflowRef {
		return "anchor"
	}
	if a.Environment != "" && c.Environment != a.Environment {
		return "anchor"
	}
	if a.ActorID != 0 {
		if c.ActorID != a.ActorID {
			return "anchor_actor"
		}
	} else if !c.RefProtected {
		return "anchor_protection"
	}
	return ""
}

// chooseKeyRef picks the custody slot the App's key will be imported into. A rotation uses
// the pre-created "-next" slot so the live key keeps signing until the new App takes over.
func (s *Service) chooseKeyRef(ctx context.Context, bundle *policy.Bundle, owner int64, role string, rotate bool) (string, *core.BrokerError) {
	ref := config.KeyRefFor(&bundle.Owner, s.d.Config.DeployKeyRing(), owner, role)
	reg, found, err := s.d.Store.GetRegistration(ctx, owner, role)
	if err != nil {
		return "", unavailable(err, core.ReasonStoreUnavailable)
	}
	if rotate {
		if !found {
			be := core.Deny(400, core.ReasonBadRequest)
			be.Matcher = "registration"
			return "", be
		}
		// Alternate between the two slots so the live key is never the target.
		// Exact compare against both spellings: a role may itself end in "-next".
		if reg.KeyRef != ref+nextSuffix && reg.KeyRef != config.KeyRef(owner, role)+nextSuffix {
			ref += nextSuffix
		}
	} else if found && reg.Status == "registered" {
		return "", core.Deny(409, core.ReasonAlreadyOnboarded)
	}
	ks, err := s.d.Custody.Describe(ctx, ref)
	if err != nil {
		return "", unavailable(err, core.ReasonKMSUnavailable)
	}
	switch ks {
	case core.KeyEmpty:
		return ref, nil
	case core.KeyEnabled:
		return "", core.Deny(409, core.ReasonAlreadyOnboarded)
	default:
		be := core.Deny(400, core.ReasonBadRequest)
		be.Matcher = "key"
		return "", be
	}
}

func newState() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Page renders the auto-submitting manifest form. It reads the state without consuming it.
func (s *Service) Page(ctx context.Context, state string) ([]byte, *core.BrokerError) {
	deny := func(be *core.BrokerError, owner int64, role string) ([]byte, *core.BrokerError) {
		be.AuditID = s.auditDeny(ctx, be, role, owner, nil)
		return nil, be
	}
	st, ok, err := s.peekState(ctx, state)
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable), 0, "")
	}
	if !ok || st.Role == installerRole {
		return deny(core.Deny(400, core.ReasonBadRequest), 0, "")
	}
	bundle := s.d.Bundles[st.OwnerID]
	var oc config.OwnerConfig
	var found bool
	if s.d.Config != nil {
		oc, found = s.d.Config.Owner(st.OwnerID)
	}
	if bundle == nil || !found {
		return deny(core.Deny(403, core.ReasonOwnerNotTrusted), st.OwnerID, st.Role)
	}
	m, ok := bundle.Manifests[st.Role]
	if !ok {
		return deny(core.Deny(400, core.ReasonUnknownRole), st.OwnerID, st.Role)
	}
	if bundle.Owner.OnboardingAgent == nil {
		be := core.Deny(400, core.ReasonBadRequest)
		be.Matcher = "agent"
		return deny(be, st.OwnerID, st.Role)
	}
	page, err := renderPage(
		appsNewURL(s.web(), oc.Kind, oc.Login, state),
		buildManifest(m, appName(oc.Login, st), st.Role, s.publicURL(), bundle.Owner.OnboardingAgent.URL, s.d.Config.WebhookURL),
	)
	if err != nil {
		return deny(core.Deny(503, core.ReasonStoreUnavailable).WithErr(err), st.OwnerID, st.Role)
	}
	return page, nil
}

// appName is the App's name, which GitHub keeps unique across all accounts: the alternate slot
// of a rotation gets a "-2" so the new App can exist beside the old one.
func appName(login string, st core.OnboardingState) string {
	name := login + "-" + st.Role
	if strings.HasSuffix(st.KeyRef, nextSuffix) {
		name += "-2"
	}
	return name
}

func (s *Service) auditRecord(st core.OnboardingState, appID int64, decision string, reason core.Reason, event string) core.AuditRecord {
	rec := core.AuditRecord{
		ID: s.d.NewID(), Time: s.d.Now(), Kind: "onboarding", Decision: decision, Reason: string(reason),
		Role: st.Role, OwnerID: st.OwnerID,
		Detail: map[string]any{"event": event, "app_id": appID, "key_ref": st.KeyRef, "rotate": st.Rotate},
	}
	if b := s.d.Bundles[st.OwnerID]; b != nil {
		rec.BundleSHA = "sha256:" + b.SHA256
	}
	return rec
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

// unavailable passes an adapter's own BrokerError through and fails every other error closed.
func unavailable(err error, r core.Reason) *core.BrokerError {
	var be *core.BrokerError
	if errors.As(err, &be) {
		c := *be
		return &c
	}
	return core.Deny(503, r).WithErr(err)
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func claimSubset(c core.Claims) map[string]any {
	return map[string]any{
		"repository": c.Repository, "repository_id": c.RepositoryID, "repository_owner_id": c.RepositoryOwnerID,
		"ref": c.Ref, "ref_protected": c.RefProtected, "sha": c.SHA, "run_id": c.RunID, "run_attempt": c.RunAttempt,
		"actor": c.Actor, "actor_id": c.ActorID, "job_workflow_ref": c.JobWorkflowRef,
		"job_workflow_sha": c.JobWorkflowSHA, "event_name": c.EventName, "environment": c.Environment,
		"runner_environment": c.RunnerEnvironment, "jti": c.JTI,
	}
}
