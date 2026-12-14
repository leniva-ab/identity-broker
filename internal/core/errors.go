package core

import "errors"

// ErrUnavailable is wrapped by adapters for transient dependency failures.
var ErrUnavailable = errors.New("unavailable")

// Reason is the stable, caller-visible denial code (SPEC §11.1).
type Reason string

const (
	ReasonBadRequest              Reason = "BAD_REQUEST"
	ReasonUnknownRole             Reason = "UNKNOWN_ROLE"
	ReasonRoleDisabled            Reason = "ROLE_DISABLED"
	ReasonOnboardingMismatch      Reason = "ONBOARDING_MISMATCH"
	ReasonWebhookSignatureInvalid Reason = "WEBHOOK_SIGNATURE_INVALID"
	ReasonOIDCInvalid             Reason = "OIDC_INVALID"
	ReasonOIDCExpired             Reason = "OIDC_EXPIRED"
	ReasonOIDCReplay              Reason = "OIDC_REPLAY"
	ReasonOwnerNotTrusted         Reason = "OWNER_NOT_TRUSTED"
	ReasonNoMatchingRule          Reason = "NO_MATCHING_RULE"
	ReasonScopeExceedsPolicy      Reason = "SCOPE_EXCEEDS_POLICY"
	ReasonAlreadyOnboarded        Reason = "ALREADY_ONBOARDED"
	ReasonKMSUnavailable          Reason = "KMS_UNAVAILABLE"
	ReasonSCMUnavailable          Reason = "SCM_UNAVAILABLE"
	ReasonStoreUnavailable        Reason = "STORE_UNAVAILABLE"
	ReasonAuditUnavailable        Reason = "AUDIT_UNAVAILABLE"
	ReasonAgentIdentityInvalid    Reason = "AGENT_IDENTITY_INVALID"
	ReasonManifestMismatch        Reason = "MANIFEST_MISMATCH"
	ReasonKeyAppMismatch          Reason = "KEY_APP_MISMATCH"
)

// AllReasons lists every declared reason.
func AllReasons() []Reason {
	return []Reason{
		ReasonBadRequest, ReasonUnknownRole, ReasonRoleDisabled, ReasonOnboardingMismatch,
		ReasonWebhookSignatureInvalid, ReasonOIDCInvalid, ReasonOIDCExpired, ReasonOIDCReplay,
		ReasonOwnerNotTrusted, ReasonNoMatchingRule, ReasonScopeExceedsPolicy,
		ReasonAlreadyOnboarded, ReasonKMSUnavailable, ReasonSCMUnavailable,
		ReasonStoreUnavailable, ReasonAuditUnavailable,
		ReasonAgentIdentityInvalid, ReasonManifestMismatch, ReasonKeyAppMismatch,
	}
}

// BrokerError is a denial with an HTTP status and reason.
type BrokerError struct {
	Status  int
	Reason  Reason
	Matcher string
	// AuditID references the audit record of this decision; it is never part of Error().
	AuditID string
	Err     error
}

// Deny builds a BrokerError.
func Deny(status int, r Reason) *BrokerError {
	return &BrokerError{Status: status, Reason: r}
}

// WithErr attaches a cause, reachable only through Unwrap.
func (e *BrokerError) WithErr(err error) *BrokerError {
	e.Err = err
	return e
}

// Error omits the wrapped error: its text may carry secrets.
func (e *BrokerError) Error() string {
	if e.Matcher != "" {
		return string(e.Reason) + " (" + e.Matcher + ")"
	}
	return string(e.Reason)
}

func (e *BrokerError) Unwrap() error { return e.Err }

// ErrNotFound is wrapped by adapters when a named item does not exist.
var ErrNotFound = errors.New("not found")

// ErrUnauthorized is wrapped by adapters when the platform refuses the credential presented.
var ErrUnauthorized = errors.New("unauthorized")
