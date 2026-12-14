// Package trace records the ordered external calls a broker makes, so end-to-end
// runs can be compared with docs/flows/*.json. It never records arguments or
// results, so traces carry no tokens or keys.
package trace

import (
	"context"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

type Event struct{ From, To, Key string }

// Recorder is safe for concurrent use. The zero value is ready.
type Recorder struct {
	mu     sync.Mutex
	events []Event
}

func (r *Recorder) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = nil
}

func (r *Recorder) add(to, key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, Event{From: "broker", To: to, Key: key})
}

// Keys lists every event key, sorted, for the flow lint.
var Keys = []string{
	"audit.write",
	"ghapi.accessible_repos",
	"ghapi.add_repos",
	"ghapi.answer_deployment",
	"ghapi.app_for_jwt",
	"ghapi.approve",
	"ghapi.auto_merge",
	"ghapi.branch_head",
	"ghapi.check_runs",
	"ghapi.convert_manifest",
	"ghapi.find_enterprise_installation",
	"ghapi.find_installation",
	"ghapi.get_deployment",
	"ghapi.get_org_ruleset",
	"ghapi.get_pr",
	"ghapi.get_repo_ruleset",
	"ghapi.install_on_org",
	"ghapi.installation_repos",
	"ghapi.mint",
	"ghapi.mint_enterprise_token",
	"ghapi.pr_commits",
	"ghapi.pr_files",
	"ghapi.ref_protected",
	"ghapi.repo_empty",
	"ghapi.revoke",
	"ghapi.run_check_suite",
	"kms.describe",
	"kms.import",
	"kms.sign",
	"oidc.verify",
	"secrets.get",
	"secrets.put",
	"store.consume_state",
	"store.delete_registration",
	"store.get_registration",
	"store.get_registration_by_app",
	"store.peek_state",
	"store.put_registration",
	"store.put_state",
	"store.release",
	"store.reserve",
}

var (
	_ core.IdentityVerifier = verifier{}
	_ core.KeyCustody       = custody{}
	_ core.StateStore       = store{}
	_ core.SCM              = scm{}
	_ core.SecretStore      = secrets{}
	_ core.AuditLog         = audit{}
)

type verifier struct {
	in core.IdentityVerifier
	r  *Recorder
}

func WrapVerifier(in core.IdentityVerifier, r *Recorder) core.IdentityVerifier {
	return verifier{in, r}
}

func (w verifier) Verify(ctx context.Context, raw string) (core.Claims, error) {
	w.r.add("oidc", "oidc.verify")
	return w.in.Verify(ctx, raw)
}

type custody struct {
	in core.KeyCustody
	r  *Recorder
}

func WrapCustody(in core.KeyCustody, r *Recorder) core.KeyCustody { return custody{in, r} }

func (w custody) SignPKCS1v15SHA256(ctx context.Context, keyRef string, digest [32]byte) ([]byte, error) {
	w.r.add("kms", "kms.sign")
	return w.in.SignPKCS1v15SHA256(ctx, keyRef, digest)
}

func (w custody) Import(ctx context.Context, keyRef string, pkcs8DER []byte) error {
	w.r.add("kms", "kms.import")
	return w.in.Import(ctx, keyRef, pkcs8DER)
}

func (w custody) Describe(ctx context.Context, keyRef string) (core.KeyState, error) {
	w.r.add("kms", "kms.describe")
	return w.in.Describe(ctx, keyRef)
}

type store struct {
	in core.StateStore
	r  *Recorder
}

func WrapStore(in core.StateStore, r *Recorder) core.StateStore { return store{in, r} }

func (w store) Reserve(ctx context.Context, kind, key string, expiresAt time.Time) (bool, error) {
	w.r.add("store", "store.reserve")
	return w.in.Reserve(ctx, kind, key, expiresAt)
}

func (w store) Release(ctx context.Context, kind, key string) error {
	w.r.add("store", "store.release")
	return w.in.Release(ctx, kind, key)
}

func (w store) DeleteRegistration(ctx context.Context, ownerID int64, role string) error {
	w.r.add("store", "store.delete_registration")
	return w.in.DeleteRegistration(ctx, ownerID, role)
}

func (w store) PutRegistration(ctx context.Context, reg core.Registration) error {
	w.r.add("store", "store.put_registration")
	return w.in.PutRegistration(ctx, reg)
}

func (w store) GetRegistration(ctx context.Context, ownerID int64, role string) (core.Registration, bool, error) {
	w.r.add("store", "store.get_registration")
	return w.in.GetRegistration(ctx, ownerID, role)
}

func (w store) GetRegistrationByAppID(ctx context.Context, appID int64) (core.Registration, bool, error) {
	w.r.add("store", "store.get_registration_by_app")
	return w.in.GetRegistrationByAppID(ctx, appID)
}

func (w store) PutOnboardingState(ctx context.Context, s core.OnboardingState) error {
	w.r.add("store", "store.put_state")
	return w.in.PutOnboardingState(ctx, s)
}

func (w store) ConsumeOnboardingState(ctx context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	w.r.add("store", "store.consume_state")
	return w.in.ConsumeOnboardingState(ctx, state, now)
}

func (w store) PeekOnboardingState(ctx context.Context, state string, now time.Time) (core.OnboardingState, bool, error) {
	w.r.add("store", "store.peek_state")
	return w.in.PeekOnboardingState(ctx, state, now)
}

type secrets struct {
	in core.SecretStore
	r  *Recorder
}

func WrapSecrets(in core.SecretStore, r *Recorder) core.SecretStore { return secrets{in, r} }

func (w secrets) Get(ctx context.Context, name string) ([]byte, error) {
	w.r.add("secrets", "secrets.get")
	return w.in.Get(ctx, name)
}

func (w secrets) Put(ctx context.Context, name string, value []byte) error {
	w.r.add("secrets", "secrets.put")
	return w.in.Put(ctx, name, value)
}

type audit struct {
	in core.AuditLog
	r  *Recorder
}

func WrapAudit(in core.AuditLog, r *Recorder) core.AuditLog { return audit{in, r} }

func (w audit) Write(ctx context.Context, rec core.AuditRecord) error {
	w.r.add("logs", "audit.write")
	return w.in.Write(ctx, rec)
}

type scm struct {
	in core.SCM
	r  *Recorder
}

func WrapSCM(in core.SCM, r *Recorder) core.SCM { return scm{in, r} }

func (w scm) FindInstallation(ctx context.Context, appJWT string, ownerID int64) (int64, error) {
	w.r.add("ghapi", "ghapi.find_installation")
	return w.in.FindInstallation(ctx, appJWT, ownerID)
}

func (w scm) InstallationRepos(ctx context.Context, appJWT string, installationID int64) ([]core.Repo, error) {
	w.r.add("ghapi", "ghapi.installation_repos")
	return w.in.InstallationRepos(ctx, appJWT, installationID)
}

func (w scm) MintToken(ctx context.Context, appJWT string, installationID int64, repoIDs []int64, p core.Permissions) (core.Token, error) {
	w.r.add("ghapi", "ghapi.mint")
	return w.in.MintToken(ctx, appJWT, installationID, repoIDs, p)
}

func (w scm) RevokeToken(ctx context.Context, token string) error {
	w.r.add("ghapi", "ghapi.revoke")
	return w.in.RevokeToken(ctx, token)
}

func (w scm) AppForJWT(ctx context.Context, appJWT string) (core.AppInfo, error) {
	w.r.add("ghapi", "ghapi.app_for_jwt")
	return w.in.AppForJWT(ctx, appJWT)
}

func (w scm) FindEnterpriseInstallation(ctx context.Context, appJWT, enterprise string) (int64, error) {
	w.r.add("ghapi", "ghapi.find_enterprise_installation")
	return w.in.FindEnterpriseInstallation(ctx, appJWT, enterprise)
}

func (w scm) MintEnterpriseToken(ctx context.Context, appJWT string, installationID int64, p core.Permissions) (core.Token, error) {
	w.r.add("ghapi", "ghapi.mint_enterprise_token")
	return w.in.MintEnterpriseToken(ctx, appJWT, installationID, p)
}

func (w scm) AccessibleRepos(ctx context.Context, token, enterprise, org string) ([]core.Repo, error) {
	w.r.add("ghapi", "ghapi.accessible_repos")
	return w.in.AccessibleRepos(ctx, token, enterprise, org)
}

func (w scm) InstallOnOrg(ctx context.Context, token, enterprise, org, clientID string, repoNames []string) (int64, error) {
	w.r.add("ghapi", "ghapi.install_on_org")
	return w.in.InstallOnOrg(ctx, token, enterprise, org, clientID, repoNames)
}

func (w scm) AddRepos(ctx context.Context, token, enterprise, org string, installationID int64, repoNames []string) error {
	w.r.add("ghapi", "ghapi.add_repos")
	return w.in.AddRepos(ctx, token, enterprise, org, installationID, repoNames)
}

func (w scm) GetPullRequest(ctx context.Context, token, repo string, number int) (core.PullRequest, error) {
	w.r.add("ghapi", "ghapi.get_pr")
	return w.in.GetPullRequest(ctx, token, repo, number)
}

func (w scm) ListPRFiles(ctx context.Context, token, repo string, number int) ([]core.PRFile, error) {
	w.r.add("ghapi", "ghapi.pr_files")
	return w.in.ListPRFiles(ctx, token, repo, number)
}

func (w scm) ListPRCommits(ctx context.Context, token, repo string, number int) ([]core.PRCommit, error) {
	w.r.add("ghapi", "ghapi.pr_commits")
	return w.in.ListPRCommits(ctx, token, repo, number)
}

func (w scm) Approve(ctx context.Context, token, repo string, number int, commitSHA string) error {
	w.r.add("ghapi", "ghapi.approve")
	return w.in.Approve(ctx, token, repo, number, commitSHA)
}

func (w scm) EnableAutoMerge(ctx context.Context, token, prNodeID, method, expectedHeadOID string) error {
	w.r.add("ghapi", "ghapi.auto_merge")
	return w.in.EnableAutoMerge(ctx, token, prNodeID, method, expectedHeadOID)
}

func (w scm) GetDeployment(ctx context.Context, token, repo string, id int64) (core.Deployment, error) {
	w.r.add("ghapi", "ghapi.get_deployment")
	return w.in.GetDeployment(ctx, token, repo, id)
}

func (w scm) RefProtected(ctx context.Context, token, repo, branch string) (bool, error) {
	w.r.add("ghapi", "ghapi.ref_protected")
	return w.in.RefProtected(ctx, token, repo, branch)
}

func (w scm) CheckRuns(ctx context.Context, token, repo, sha string) ([]core.CheckRun, error) {
	w.r.add("ghapi", "ghapi.check_runs")
	return w.in.CheckRuns(ctx, token, repo, sha)
}

func (w scm) BranchHead(ctx context.Context, token, repo, branch string) (string, error) {
	w.r.add("ghapi", "ghapi.branch_head")
	return w.in.BranchHead(ctx, token, repo, branch)
}

func (w scm) RunCheckSuiteID(ctx context.Context, token, repo string, runID int64) (int64, error) {
	w.r.add("ghapi", "ghapi.run_check_suite")
	return w.in.RunCheckSuiteID(ctx, token, repo, runID)
}

func (w scm) AnswerDeployment(ctx context.Context, token, callbackURL, environment, state, comment string) error {
	w.r.add("ghapi", "ghapi.answer_deployment")
	return w.in.AnswerDeployment(ctx, token, callbackURL, environment, state, comment)
}

func (w scm) RepoEmpty(ctx context.Context, token, repo string) (bool, error) {
	w.r.add("ghapi", "ghapi.repo_empty")
	return w.in.RepoEmpty(ctx, token, repo)
}

func (w scm) GetOrgRuleset(ctx context.Context, token, org string, id int64) ([]core.BypassActor, error) {
	w.r.add("ghapi", "ghapi.get_org_ruleset")
	return w.in.GetOrgRuleset(ctx, token, org, id)
}

func (w scm) GetRepoRuleset(ctx context.Context, token, repo string, id int64) ([]core.BypassActor, error) {
	w.r.add("ghapi", "ghapi.get_repo_ruleset")
	return w.in.GetRepoRuleset(ctx, token, repo, id)
}

func (w scm) ConvertManifest(ctx context.Context, code string) (core.Conversion, error) {
	w.r.add("ghapi", "ghapi.convert_manifest")
	return w.in.ConvertManifest(ctx, code)
}
