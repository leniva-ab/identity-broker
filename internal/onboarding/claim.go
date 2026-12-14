package onboarding

import (
	"context"
	"errors"
	"maps"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	outcomeImported         = "imported"
	outcomeManifestMismatch = string(core.ReasonManifestMismatch)
	outcomeImportFailed     = string(core.ReasonImportFailed)
	outcomeKeyAppMismatch   = string(core.ReasonKeyAppMismatch)
)

// ClaimResponse is what the agent needs to create and import one App (SPEC §11.2).
type ClaimResponse struct {
	OwnerID    int64
	OwnerLogin string
	Role       string
	Rotate     bool
	KeyRef     string
	// SecretName is the webhook secret of the slot; empty for roles without webhooks.
	SecretName  string
	Permissions core.Permissions
	Events      []string
	// Enterprise is the enterprise slug of role installer and empty for every other role.
	Enterprise string
}

// ResultRequest is the agent's report on one claimed state.
type ResultRequest struct {
	State    string
	AppID    int64
	ClientID string
	Slug     string
	Outcome  string
}

// peekState reads a state a start created. The claimed namespace is not reachable through it.
func (s *Service) peekState(ctx context.Context, state string) (core.OnboardingState, bool, error) {
	if state == "" || strings.Contains(state, "/") {
		return core.OnboardingState{}, false, nil
	}
	return s.d.Store.PeekOnboardingState(ctx, state, s.d.Now())
}

// verifyAgent turns the agent's cloud token into a principal.
func (s *Service) verifyAgent(ctx context.Context, token string) (agentid.Principal, *core.BrokerError) {
	if s.d.Agent == nil {
		return agentid.Principal{}, core.Deny(403, core.ReasonAgentIdentityInvalid)
	}
	p, err := s.d.Agent.Verify(ctx, token)
	if err != nil {
		return agentid.Principal{}, core.Deny(403, core.ReasonAgentIdentityInvalid).WithErr(err)
	}
	return p, nil
}

// agentRegistered checks p is the agent the state's owner registered in the bundle.
func (s *Service) agentRegistered(p agentid.Principal, owner int64) *core.BrokerError {
	b := s.d.Bundles[owner]
	if b == nil || b.Owner.OnboardingAgent == nil || !p.Matches(b.Owner.OnboardingAgent.Identity) {
		return core.Deny(403, core.ReasonAgentIdentityInvalid)
	}
	return nil
}

// Claim hands the agent what it must create, once per state. The identity is checked against
// the state's owner before the state is consumed, so a wrong caller cannot burn it.
func (s *Service) Claim(ctx context.Context, agentToken, state string) (ClaimResponse, *core.BrokerError) {
	var st core.OnboardingState
	deny := func(be *core.BrokerError) (ClaimResponse, *core.BrokerError) {
		be.AuditID = s.auditDeny(ctx, be, st.Role, st.OwnerID, nil)
		return ClaimResponse{}, be
	}
	p, be := s.verifyAgent(ctx, agentToken)
	if be != nil {
		return deny(be)
	}
	st, ok, err := s.peekState(ctx, state)
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !ok {
		return deny(core.Deny(400, core.ReasonBadRequest))
	}
	if be := s.agentRegistered(p, st.OwnerID); be != nil {
		return deny(be)
	}
	bundle := s.d.Bundles[st.OwnerID]
	perms, events, ok := expectedApp(bundle, st.Role)
	if !ok {
		return deny(core.Deny(400, core.ReasonUnknownRole))
	}

	st, ok, err = s.d.Store.ConsumeOnboardingState(ctx, state, s.d.Now())
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !ok {
		return deny(core.Deny(400, core.ReasonBadRequest))
	}
	claimed := st
	claimed.State = claimedPrefix + state
	if err := s.d.Store.PutOnboardingState(ctx, claimed); err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}

	rec := s.stateRecord(st, state, 0, "allow", "", "claim")
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		ae := core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
		ae.AuditID = rec.ID
		return ClaimResponse{}, ae
	}
	out := ClaimResponse{
		OwnerID: st.OwnerID, OwnerLogin: st.OwnerLogin, Role: st.Role, Rotate: st.Rotate, KeyRef: st.KeyRef,
		Permissions: perms, Events: events,
	}
	if policy.WebhookRole(st.Role) {
		out.SecretName = config.SecretNameForKey(st.KeyRef)
	}
	if st.Role == installerRole {
		out.Enterprise = bundle.Owner.Enterprise
	}
	return out, nil
}

// expectedApp is the permissions and events a role's App must have: its manifest's, or for the
// manifest-less installer its fixed permission set and no events.
func expectedApp(b *policy.Bundle, role string) (core.Permissions, []string, bool) {
	if m, ok := b.Manifests[role]; ok {
		return maps.Clone(m.DefaultPermissions), append([]string{}, m.DefaultEvents...), true
	}
	if role == installerRole {
		return policy.InstallerPermissions(), []string{}, true
	}
	return nil, nil, false
}

// Result verifies what the agent reports and, only then, registers the App. The claimed state is
// consumed before any check, so a result is accepted once whatever its outcome.
func (s *Service) Result(ctx context.Context, agentToken string, r ResultRequest) (ResultResponse, *core.BrokerError) {
	var st core.OnboardingState
	deny := func(be *core.BrokerError) (ResultResponse, *core.BrokerError) {
		be.AuditID = s.auditDeny(ctx, be, st.Role, st.OwnerID, nil)
		return ResultResponse{}, be
	}
	p, be := s.verifyAgent(ctx, agentToken)
	if be != nil {
		return deny(be)
	}
	if r.State == "" || strings.Contains(r.State, "/") {
		return deny(core.Deny(400, core.ReasonBadRequest))
	}
	st, ok, err := s.d.Store.PeekOnboardingState(ctx, claimedPrefix+r.State, s.d.Now())
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !ok {
		return deny(core.Deny(400, core.ReasonBadRequest))
	}
	if be := s.agentRegistered(p, st.OwnerID); be != nil {
		return deny(be)
	}
	switch r.Outcome {
	case outcomeImported:
		if r.AppID <= 0 || r.ClientID == "" || r.Slug == "" {
			return deny(core.Deny(400, core.ReasonBadRequest))
		}
	case outcomeManifestMismatch, outcomeImportFailed, outcomeKeyAppMismatch:
	default:
		return deny(core.Deny(400, core.ReasonBadRequest))
	}

	cons, ok, err := s.d.Store.ConsumeOnboardingState(ctx, claimedPrefix+r.State, s.d.Now())
	if err != nil {
		return deny(unavailable(err, core.ReasonStoreUnavailable))
	}
	if !ok || cons.OwnerID != st.OwnerID || cons.Role != st.Role {
		return deny(core.Deny(400, core.ReasonBadRequest))
	}
	st = cons

	if r.Outcome != outcomeImported {
		// The agent reports its own failure; nothing is registered.
		rec := s.stateRecord(st, r.State, r.AppID, "deny", core.Reason(r.Outcome), "result_failed")
		if err := s.d.Audit.Write(ctx, rec); err != nil {
			ae := core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
			ae.AuditID = rec.ID
			return ResultResponse{}, ae
		}
		return ResultResponse{}, nil
	}
	if be := s.verifyImported(ctx, st, r); be != nil {
		return ResultResponse{}, s.failResult(ctx, be, st, r)
	}

	reg := core.Registration{
		OwnerID: st.OwnerID, Role: st.Role, AppID: r.AppID, ClientID: r.ClientID,
		Slug: r.Slug, KeyRef: st.KeyRef, Status: "registered",
	}
	if st.Rotate {
		// A rotation's App stays pending until Promote, so the old App keeps serving meanwhile.
		reg.Role, reg.Status = core.PendingRole(st.Role), "pending"
	}
	if be := s.register(ctx, st, reg); be != nil {
		return ResultResponse{}, s.failResult(ctx, be, st, r)
	}
	// The install is audited before the result record, which stays the last record of the flow.
	resp := s.installApp(ctx, st.OwnerID, st.Role, reg, 0, true)
	rec := s.stateRecord(st, r.State, r.AppID, "allow", "", "result")
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		ae := core.Deny(503, core.ReasonAuditUnavailable).WithErr(err)
		ae.AuditID = rec.ID
		return ResultResponse{}, ae
	}
	return resp, nil
}

// verifyImported checks, independently of the agent, that the key in the slot authenticates as the
// reported App and that the App is the one the claim asked for. One authenticated GET /app proves both.
func (s *Service) verifyImported(ctx context.Context, st core.OnboardingState, r ResultRequest) *core.BrokerError {
	ks, err := s.d.Custody.Describe(ctx, st.KeyRef)
	if err != nil {
		return unavailable(err, core.ReasonKMSUnavailable)
	}
	if ks != core.KeyEnabled {
		return core.Deny(400, core.ReasonKeyAppMismatch)
	}
	jwt, err := core.BuildAppJWT(ctx, s.d.Custody, st.KeyRef, r.AppID, s.d.Now())
	if err != nil {
		return unavailable(err, core.ReasonKMSUnavailable)
	}
	info, err := s.d.SCM.AppForJWT(ctx, jwt)
	if errors.Is(err, core.ErrUnauthorized) {
		return core.Deny(400, core.ReasonKeyAppMismatch)
	}
	if err != nil {
		return unavailable(err, core.ReasonSCMUnavailable)
	}
	if info.ID != r.AppID || info.Slug != r.Slug || info.ClientID != r.ClientID {
		return core.Deny(400, core.ReasonKeyAppMismatch)
	}
	if st.Role == installerRole {
		// The enterprise-owned installer App has no manifest: it must belong to the owner's enterprise.
		enterprise := s.d.Bundles[st.OwnerID].Owner.Enterprise
		if enterprise == "" || info.OwnerType != "Enterprise" || info.OwnerSlug != enterprise {
			return core.Deny(400, core.ReasonManifestMismatch)
		}
		return nil
	}
	m, ok := s.d.Bundles[st.OwnerID].Manifests[st.Role]
	if !ok {
		return core.Deny(400, core.ReasonUnknownRole)
	}
	if info.OwnerID != st.OwnerID || !maps.Equal(info.Permissions, m.DefaultPermissions) || !sameSet(info.Events, m.DefaultEvents) {
		return core.Deny(400, core.ReasonManifestMismatch)
	}
	return nil
}

// register stores reg. Two starts can both pass the Start checks, so one result at a time is let
// into the slot and the recheck under it sees what the previous one left.
func (s *Service) register(ctx context.Context, st core.OnboardingState, reg core.Registration) *core.BrokerError {
	won, err := s.d.Store.Reserve(ctx, slotKind, st.KeyRef, s.d.Now().Add(stateTTL))
	if err != nil {
		return unavailable(err, core.ReasonStoreUnavailable)
	}
	if !won {
		return core.Deny(409, core.ReasonAlreadyOnboarded)
	}
	defer func() { _ = s.d.Store.Release(context.WithoutCancel(ctx), slotKind, st.KeyRef) }()
	if !st.Rotate {
		cur, found, err := s.d.Store.GetRegistration(ctx, st.OwnerID, st.Role)
		if err != nil {
			return unavailable(err, core.ReasonStoreUnavailable)
		}
		if found && cur.Status == "registered" {
			return core.Deny(409, core.ReasonAlreadyOnboarded)
		}
	}
	if err := s.d.Store.PutRegistration(ctx, reg); err != nil {
		return unavailable(err, core.ReasonStoreUnavailable)
	}
	return nil
}

func (s *Service) stateRecord(st core.OnboardingState, state string, appID int64, decision string, reason core.Reason, event string) core.AuditRecord {
	rec := s.auditRecord(st, appID, decision, reason, event)
	rec.Detail["state"] = state
	return rec
}

// failResult audits a result the broker refused and attaches the audit ID.
func (s *Service) failResult(ctx context.Context, be *core.BrokerError, st core.OnboardingState, r ResultRequest) *core.BrokerError {
	rec := s.stateRecord(st, r.State, r.AppID, "deny", be.Reason, "result_failed")
	be.AuditID = rec.ID
	if err := s.d.Audit.Write(ctx, rec); err != nil {
		oplog.Failure(s.d.Logger, "result audit write failed", rec.ID, err)
	}
	oplog.Deny(s.d.Logger, rec.ID, be, st.Role, st.OwnerID)
	return be
}
