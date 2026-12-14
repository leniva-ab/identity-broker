package core

import (
	"context"
	"time"
)

type IdentityVerifier interface {
	Verify(ctx context.Context, raw string) (Claims, error)
}

// KeySigner signs with a custody key without ever holding it.
type KeySigner interface {
	SignPKCS1v15SHA256(ctx context.Context, keyRef string, digest [32]byte) ([]byte, error)
}

type KeyCustody interface {
	KeySigner
	Import(ctx context.Context, keyRef string, pkcs8DER []byte) error
	Describe(ctx context.Context, keyRef string) (KeyState, error)
}

type StateStore interface {
	// Reserve returns false when a live entry exists; expired entries are replaceable.
	Reserve(ctx context.Context, kind, key string, expiresAt time.Time) (bool, error)
	// Release drops a live Reserve entry so the key can be reserved again; a missing entry is not an error.
	Release(ctx context.Context, kind, key string) error
	// PutRegistration overwrites by (OwnerID, Role). An App ID belongs to exactly one
	// (OwnerID, Role): it errors when r.AppID is registered under another key. Re-putting
	// the same key with a new AppID (rotation) replaces it and frees the old App ID.
	PutRegistration(ctx context.Context, r Registration) error
	// DeleteRegistration removes the registration and frees its App ID; a missing one is not an error.
	DeleteRegistration(ctx context.Context, ownerID int64, role string) error
	GetRegistration(ctx context.Context, ownerID int64, role string) (Registration, bool, error)
	GetRegistrationByAppID(ctx context.Context, appID int64) (Registration, bool, error)
	PutOnboardingState(ctx context.Context, s OnboardingState) error
	// ConsumeOnboardingState atomically removes the state whether or not it has expired;
	// it returns false if the state is missing or expired.
	ConsumeOnboardingState(ctx context.Context, state string, now time.Time) (OnboardingState, bool, error)
	// PeekOnboardingState reads a state without removing it; it returns false if the state
	// is missing or expired.
	PeekOnboardingState(ctx context.Context, state string, now time.Time) (OnboardingState, bool, error)
}

type AuditLog interface {
	Write(ctx context.Context, r AuditRecord) error
}

type SecretStore interface {
	Get(ctx context.Context, name string) ([]byte, error)
	Put(ctx context.Context, name string, value []byte) error
}

// AppAPI covers GitHub App authentication and installation tokens.
type AppAPI interface {
	// FindInstallation matches account.id in GET /app/installations.
	FindInstallation(ctx context.Context, appJWT string, ownerID int64) (int64, error)
	// InstallationRepos mints a metadata-only token, lists, then revokes it.
	InstallationRepos(ctx context.Context, appJWT string, installationID int64) ([]Repo, error)
	MintToken(ctx context.Context, appJWT string, installationID int64, repoIDs []int64, p Permissions) (Token, error)
	RevokeToken(ctx context.Context, token string) error
	// AppForJWT is GET /app: the App appJWT authenticates as. A JWT GitHub refuses wraps ErrUnauthorized.
	AppForJWT(ctx context.Context, appJWT string) (AppInfo, error)
}

// AppInfo is what GitHub publishes about an App.
type AppInfo struct {
	ID, OwnerID int64
	Slug        string
	ClientID    string
	// OwnerType is "Organization", "User" or "Enterprise". An enterprise owner has no login or
	// type in GET /app: it carries a slug, which OwnerSlug holds.
	OwnerType, OwnerLogin, OwnerSlug string
	Permissions                      Permissions
	Events                           []string
}

type PullRequest struct {
	Number                                   int
	NodeID, HeadSHA, HeadRef, BaseRef, State string
	AuthorLogin                              string
	AuthorID                                 int64
	AuthorType                               string
	Draft                                    bool
}

// PRCommit is one commit of a pull request. A zero CommitterID means GitHub linked no account.
type PRCommit struct {
	SHA                   string
	AuthorID, CommitterID int64
	Verified              bool
	VerificationReason    string
}

type PRFile struct{ Filename, Status, Patch string }

type PRAPI interface {
	GetPullRequest(ctx context.Context, token, repoFullName string, number int) (PullRequest, error)
	// ListPRFiles paginates; more than 3000 files is an error.
	ListPRFiles(ctx context.Context, token, repoFullName string, number int) ([]PRFile, error)
	// ListPRCommits fails closed on a commit without a GitHub author and on a list that
	// may be truncated (250 or more commits).
	ListPRCommits(ctx context.Context, token, repoFullName string, number int) ([]PRCommit, error)
	Approve(ctx context.Context, token, repoFullName string, number int, commitSHA string) error
	// EnableAutoMerge is refused by GitHub if the PR head is no longer expectedHeadOID.
	EnableAutoMerge(ctx context.Context, token, prNodeID, method, expectedHeadOID string) error
}

type CheckRun struct {
	Name, Status, Conclusion string
	AppID, CheckSuiteID      int64
}

// Deployment is what the API says about a deployment; a webhook payload is only a hint.
type Deployment struct {
	ID                    int64
	Ref, SHA, Environment string
}

type DeployAPI interface {
	// GetDeployment fails closed on an invalid id or a malformed commit SHA in the answer.
	GetDeployment(ctx context.Context, token, repoFullName string, id int64) (Deployment, error)
	// RefProtected is true iff a deletion, non_fast_forward, pull_request or update rule applies.
	RefProtected(ctx context.Context, token, repoFullName, branch string) (bool, error)
	CheckRuns(ctx context.Context, token, repoFullName, sha string) ([]CheckRun, error)
	// BranchHead is the commit SHA a branch points to; a missing branch is an error.
	BranchHead(ctx context.Context, token, repoFullName, branch string) (string, error)
	// RunCheckSuiteID is the check suite of a workflow run.
	RunCheckSuiteID(ctx context.Context, token, repoFullName string, runID int64) (int64, error)
	// AnswerDeployment state is "approved" or "rejected".
	AnswerDeployment(ctx context.Context, token, callbackURL, environment, state, comment string) error
	// RepoEmpty is true when the commits API answers 409.
	RepoEmpty(ctx context.Context, token, repoFullName string) (bool, error)
}

type BypassActor struct {
	ActorID   int64
	ActorType string
}

type RulesetAPI interface {
	GetOrgRuleset(ctx context.Context, token, org string, id int64) ([]BypassActor, error)
	GetRepoRuleset(ctx context.Context, token, repoFullName string, id int64) ([]BypassActor, error)
}

type Conversion struct {
	AppID, OwnerID                   int64
	OwnerLogin, Slug, ClientID       string
	PEM, WebhookSecret, ClientSecret []byte
	Permissions                      Permissions
	Events                           []string
}

type ManifestAPI interface {
	ConvertManifest(ctx context.Context, code string) (Conversion, error)
}

// EnterpriseAPI is the enterprise-owned installer App's part of the GitHub API (SPEC §8.2).
type EnterpriseAPI interface {
	// FindEnterpriseInstallation matches account.slug in GET /app/installations.
	FindEnterpriseInstallation(ctx context.Context, appJWT, enterprise string) (int64, error)
	// MintEnterpriseToken mints an installation token without repositories, for an enterprise installation.
	MintEnterpriseToken(ctx context.Context, appJWT string, installationID int64, p Permissions) (Token, error)
	// AccessibleRepos lists every repository of org the enterprise can install Apps on, by current name.
	AccessibleRepos(ctx context.Context, token, enterprise, org string) ([]Repo, error)
	// InstallOnOrg installs the App with clientID on org with repository_selection selected and
	// exactly repoNames, and returns the new installation ID.
	InstallOnOrg(ctx context.Context, token, enterprise, org, clientID string, repoNames []string) (int64, error)
	// AddRepos adds repoNames to an installation the App already has on org.
	AddRepos(ctx context.Context, token, enterprise, org string, installationID int64, repoNames []string) error
}

// SCM is everything the broker needs from GitHub.
type SCM interface {
	AppAPI
	EnterpriseAPI
	PRAPI
	DeployAPI
	RulesetAPI
	ManifestAPI
}
