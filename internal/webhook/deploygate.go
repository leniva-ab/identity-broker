package webhook

import (
	"context"
	"slices"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var gatePerms = core.Permissions{"deployments": "write", "actions": "read", "checks": "read"}

// deployGate answers a deployment protection rule request (SPEC §9). The payload only says
// which deployment to look at; every fact the verdict rests on is re-read through the API.
// Anything unknown or failing is a rejection.
func (rt *Router) deployGate(ctx context.Context, d delivery) {
	if d.event != "deployment_protection_rule" {
		rt.record(ctx, d, "ignored", "event", nil)
		return
	}
	if d.ev.Action != "requested" {
		rt.record(ctx, d, "ignored", "action", nil)
		return
	}
	ev := d.ev
	if rt.d.Bundles[d.reg.OwnerID] == nil || rt.d.Config == nil || ev.Repository.ID <= 0 ||
		ev.Deployment.ID <= 0 || ev.DeploymentCallbackURL == "" || ev.Environment == "" {
		rt.gateRecord(ctx, d, "rejected", "invalid event", false)
		return
	}
	token, release, err := rt.mint(ctx, d.reg.OwnerID, "deploy-gate", []int64{ev.Repository.ID}, gatePerms)
	if err != nil {
		rt.gateRecord(ctx, d, "rejected", "token unavailable", false)
		return
	}
	defer release()

	reason := rt.gateVerdict(ctx, d, token)
	state, comment, outcome := "approved", "approved by the ibroker deployment gate", "approved"
	if reason != "" {
		state, comment, outcome = "rejected", "rejected by the ibroker deployment gate: "+reason, "rejected"
	} else {
		reason = "all checks passed"
	}
	err = rt.d.SCM.AnswerDeployment(ctx, token, ev.DeploymentCallbackURL, ev.Environment, state, comment)
	rt.gateRecord(ctx, d, outcome, reason, err == nil)
}

// gateVerdict returns "" to approve, or the short reason to reject.
func (rt *Router) gateVerdict(ctx context.Context, d delivery, token string) string {
	ev := d.ev
	owner, ok := rt.d.Config.Owner(d.reg.OwnerID)
	repo := ev.Repository.FullName
	if !ok || !strings.EqualFold(strings.SplitN(repo, "/", 2)[0], owner.Login) {
		return "repository mismatch"
	}
	dep, err := rt.d.SCM.GetDeployment(ctx, token, repo, ev.Deployment.ID)
	if err != nil {
		return "lookup failed"
	}
	if dep.Environment == "" || dep.Environment != ev.Environment {
		return "environment mismatch"
	}
	if strings.HasPrefix(dep.Ref, "refs/tags/") {
		return "tag deployments unsupported"
	}
	branch := strings.TrimPrefix(dep.Ref, "refs/heads/")
	protected, err := rt.d.SCM.RefProtected(ctx, token, repo, branch)
	if err != nil {
		return "lookup failed"
	}
	if !protected {
		return "ref not protected"
	}
	runs, err := rt.d.SCM.CheckRuns(ctx, token, repo, dep.SHA)
	if err != nil {
		return "lookup failed"
	}
	if len(runs) == 0 {
		return "no check runs"
	}
	for _, r := range runs {
		if r.Status != "completed" || !slices.Contains([]string{"success", "neutral", "skipped"}, r.Conclusion) {
			return "checks not successful"
		}
	}
	now := rt.d.Now()
	policy := rt.d.Bundles[d.reg.OwnerID].Policies["deploy-gate"]
	matched := false
	for _, rule := range policy.Rules {
		if ok, _ := rule.MatchDeployment(ev.Repository.ID, "refs/heads/"+branch, dep.Environment, now); ok {
			matched = true
			break
		}
	}
	if !matched {
		return "no matching rule"
	}
	if _, frozen := policy.ActiveFreeze(dep.Environment, now); frozen {
		return "change freeze active"
	}
	return ""
}

func (rt *Router) gateRecord(ctx context.Context, d delivery, outcome, reason string, answered bool) {
	decision := "deny"
	if outcome == "approved" {
		decision = "allow"
	}
	rec := core.AuditRecord{
		ID: rt.d.NewID(), Time: rt.d.Now(), Kind: "webhook", Decision: decision, Role: d.reg.Role, OwnerID: d.reg.OwnerID,
		Detail: map[string]any{
			"outcome": outcome, "reason": reason, "answered": answered, "delivery": d.id, "event": d.event,
			"action": d.ev.Action, "environment": d.ev.Environment, "deployment": d.ev.Deployment.ID,
		},
	}
	if d.ev.Repository.ID != 0 {
		rec.RepositoryIDs = []int64{d.ev.Repository.ID}
	}
	if b := rt.d.Bundles[d.reg.OwnerID]; b != nil {
		rec.BundleSHA = "sha256:" + b.SHA256
	}
	_ = rt.d.Audit.Write(ctx, rec)
}
