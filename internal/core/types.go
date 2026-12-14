// Package core holds the shared domain types and ports of the broker.
package core

import "time"

// Claims are the verified GitHub Actions OIDC claims.
type Claims struct {
	Issuer, Audience, Subject, JTI, Repository, Ref, JobWorkflowRef, JobWorkflowSHA, WorkflowRef,
	EventName, Environment, RunnerEnvironment, SHA, RunID, RunAttempt, Actor string
	RepositoryOwnerID, RepositoryID, ActorID int64
	RefProtected                             bool
	IssuedAt, NotBefore, ExpiresAt           time.Time
}

// Permissions maps a permission name to its level, e.g. "contents" -> "write".
type Permissions map[string]string

type TokenRequest struct {
	Role         string
	Repositories []string
	Permissions  Permissions
}

type Repo struct {
	ID, OwnerID int64
	Name        string
	FullName    string
}

type Token struct {
	Value     string
	ExpiresAt time.Time
}

type TokenResult struct {
	Token        string
	ExpiresAt    time.Time
	Repositories []string
	Permissions  Permissions
	PolicyBundle string
	AuditID      string
}

// NextRoleSuffix marks the role key of a pending registration: the App a rotation created,
// which serves nothing until an admin promotes it.
const NextRoleSuffix = "@next"

// PendingRole is the role key under which a rotation stores the new App's registration.
func PendingRole(role string) string { return role + NextRoleSuffix }

type Registration struct {
	OwnerID  int64
	Role     string
	AppID    int64
	ClientID string
	Slug     string
	KeyRef   string
	Status   string // "registered" | "pending" | "IMPORT_FAILED"
}

type OnboardingState struct {
	State      string
	OwnerID    int64
	OwnerLogin string
	Role       string
	Rotate     bool
	// KeyRef is the custody slot the callback imports the App's private key into.
	KeyRef    string
	ExpiresAt time.Time
}

// KeyState is the custody state of a key; the zero value is KeyMissing so an
// unknown state fails closed.
type KeyState int

const (
	KeyMissing KeyState = iota
	KeyEmpty
	KeyEnabled
)

type AuditRecord struct {
	ID                              string
	Time                            time.Time
	Kind                            string // "token" | "deny" | "onboarding" | "webhook" | "alert"
	Decision, Reason, Matcher, Role string
	OwnerID                         int64
	Claims                          map[string]any
	RepositoryIDs                   []int64
	Permissions                     Permissions
	BundleSHA, TokenSHA256          string
	Detail                          map[string]any
}
