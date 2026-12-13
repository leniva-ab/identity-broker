package webhook

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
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
		oplog.Failure(rt.d.Logger, "gate token mint failed", "", err, "owner_id", d.reg.OwnerID, "delivery", d.id)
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
	if err != nil {
		oplog.Failure(rt.d.Logger, "deployment answer failed", "", err,
			"role", d.reg.Role, "owner_id", d.reg.OwnerID, "delivery", d.id, "state", state)
	}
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
	runID, ok := callbackRunID(ev.DeploymentCallbackURL, repo)
	if !ok {
		return "invalid callback"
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
	// Rules and the check list are looked up by name, so the name must really be a branch whose
	// head is the deployed commit; a tag or a commit SHA named like a branch must not pass.
	if isHexSHA(dep.Ref) {
		return "ref is a commit"
	}
	branch := strings.TrimPrefix(dep.Ref, "refs/heads/")
	head, err := rt.d.SCM.BranchHead(ctx, token, repo, branch)
	if err != nil {
		return "lookup failed"
	}
	if head != dep.SHA {
		return "ref not at deployed commit"
	}
	protected, err := rt.d.SCM.RefProtected(ctx, token, repo, branch)
	if err != nil {
		return "lookup failed"
	}
	if !protected {
		return "ref not protected"
	}
	suite, err := rt.d.SCM.RunCheckSuiteID(ctx, token, repo, runID)
	if err != nil {
		return "lookup failed"
	}
	runs, err := rt.d.SCM.CheckRuns(ctx, token, repo, dep.SHA)
	if err != nil {
		return "lookup failed"
	}
	n := 0
	for _, r := range runs {
		// The run asking for approval has its own check run, still waiting. Only a run that is
		// not completed is skipped: a finished job of the same suite that failed still rejects.
		if r.CheckSuiteID == suite && r.Status != "completed" {
			continue
		}
		n++
		if r.Status != "completed" || !slices.Contains([]string{"success", "neutral", "skipped"}, r.Conclusion) {
			return "checks not successful"
		}
	}
	if n == 0 {
		return "no check runs"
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
	rt.write(ctx, rec)
}

func isHexSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// callbackRunID parses /repos/{owner}/{repo}/actions/runs/{id}/deployment_protection_rule and
// requires it to name the event's repository and a canonical positive run ID.
func callbackRunID(raw, repo string) (int64, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, false
	}
	seg := strings.Split(u.Path, "/")
	if len(seg) != 8 || seg[0] != "" || seg[1] != "repos" || seg[4] != "actions" || seg[5] != "runs" ||
		seg[7] != "deployment_protection_rule" || !strings.EqualFold(seg[2]+"/"+seg[3], repo) {
		return 0, false
	}
	id, err := strconv.ParseInt(seg[6], 10, 64)
	if err != nil || id <= 0 || strconv.FormatInt(id, 10) != seg[6] {
		return 0, false
	}
	return id, true
}
