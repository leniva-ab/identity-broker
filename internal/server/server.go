// Package server is the public HTTP edge: routes per mode, strict request decoding and the
// error envelope of SPEC §11.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
)

const (
	maxTokenBody   = 64 << 10
	maxOnboardBody = 4 << 10
	maxWebhookBody = 25 << 20
)

// TokenExchanger turns an OIDC token and a request into an installation token.
type TokenExchanger interface {
	Exchange(ctx context.Context, rawOIDC string, req core.TokenRequest) (core.TokenResult, *core.BrokerError)
}

// Onboarder drives GitHub App registration (onboarding mode).
type Onboarder interface {
	Start(ctx context.Context, rawOIDC, role string, rotate bool) (string, *core.BrokerError)
	// Promote makes the App a rotation created the live App of the role.
	Promote(ctx context.Context, rawOIDC, role string) *core.BrokerError
	Page(ctx context.Context, state string) ([]byte, *core.BrokerError)
	// PageCSP is the Content-Security-Policy the server sets on the page Page returns.
	PageCSP() string
	Callback(ctx context.Context, code, state string) *core.BrokerError
	// Claim and Result take the onboarding agent's cloud identity token.
	Claim(ctx context.Context, agentToken, state string) (onboarding.ClaimResponse, *core.BrokerError)
	Result(ctx context.Context, agentToken string, r onboarding.ResultRequest) (onboarding.ResultResponse, *core.BrokerError)
}

// Handlers are the collaborators behind the routes. A nil handler answers 503.
type Handlers struct {
	Exchange   TokenExchanger
	Onboarding Onboarder
	Webhooks   http.Handler
	Version    string
	BundleSHAs []string
	// Audit receives a deny record for each request the edge rejects before a service sees it.
	// Optional; the write is best effort.
	Audit core.AuditLog
	// Now and NewID default to the wall clock and random IDs.
	Now   func() time.Time
	NewID func() string
}

type srv struct{ h Handlers }

// New returns the router for mode ("exchange", "onboarding" or "combined"). Anything else is 404.
func New(mode string, h Handlers) http.Handler {
	if h.Now == nil {
		h.Now = time.Now
	}
	if h.NewID == nil {
		h.NewID = randomID
	}
	s := &srv{h: h}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	// "combined" serves both route sets from one process; config allows it only on the local cloud.
	if mode == "exchange" || mode == "combined" {
		mux.HandleFunc("POST /v1/tokens", s.tokens)
		mux.HandleFunc("POST /v1/webhooks/github", s.webhooks)
	}
	if mode == "onboarding" || mode == "combined" {
		mux.HandleFunc("POST /v1/apps/onboarding", s.onboardStart)
		mux.HandleFunc("GET /v1/apps/onboarding/{state}", s.onboardPage)
		mux.HandleFunc("GET /v1/apps/callback", s.onboardCallback)
		mux.HandleFunc("POST /v1/apps/onboarding/claim", s.onboardClaim)
		mux.HandleFunc("POST /v1/apps/onboarding/result", s.onboardResult)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

// writeJSON writes v with the given status. Every JSON body is non-cacheable.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Reason  string `json:"reason"`
	AuditID string `json:"audit_id"`
}

// fail writes the error envelope from the fields only: Matcher and Err never leave the process.
func fail(w http.ResponseWriter, be *core.BrokerError) {
	status := be.Status
	if status < 400 || status > 599 {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, errorBody{Reason: string(be.Reason), AuditID: be.AuditID})
}

func failReason(w http.ResponseWriter, status int, r core.Reason) {
	fail(w, core.Deny(status, r))
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// reject answers a request the edge refuses and, when an audit log is wired, records the denial
// so the caller's audit_id leads somewhere. stage names the check that failed.
func (s *srv) reject(w http.ResponseWriter, r *http.Request, status int, reason core.Reason, stage string) {
	be := core.Deny(status, reason)
	if s.h.Audit != nil {
		id := s.h.NewID()
		_ = s.h.Audit.Write(context.WithoutCancel(r.Context()), core.AuditRecord{
			ID: id, Time: s.h.Now(), Kind: "deny", Decision: "deny", Reason: string(reason),
			Detail: map[string]any{"stage": stage, "path": r.URL.Path},
		})
		be.AuditID = id
	}
	fail(w, be)
}

func unavailable(w http.ResponseWriter) {
	failReason(w, http.StatusServiceUnavailable, core.ReasonStoreUnavailable)
}

func bearer(r *http.Request) (string, bool) {
	scheme, tok, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	tok = strings.TrimSpace(tok)
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" {
		return "", false
	}
	return tok, true
}

// decodeStrict reads one JSON object of at most limit bytes, rejecting unknown fields and
// trailing data.
func decodeStrict(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	return true
}

func (s *srv) healthz(w http.ResponseWriter, _ *http.Request) {
	bundles := s.h.BundleSHAs
	if bundles == nil {
		bundles = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Version string   `json:"version"`
		Bundles []string `json:"bundles"`
	}{s.h.Version, bundles})
}

type tokenRequest struct {
	Role         string            `json:"role"`
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
}

type tokenResponse struct {
	Token        string            `json:"token"`
	ExpiresAt    string            `json:"expires_at"`
	Repositories []string          `json:"repositories"`
	Permissions  map[string]string `json:"permissions"`
	PolicyBundle string            `json:"policy_bundle"`
	AuditID      string            `json:"audit_id"`
}

func (s *srv) tokens(w http.ResponseWriter, r *http.Request) {
	if s.h.Exchange == nil {
		unavailable(w)
		return
	}
	raw, ok := bearer(r)
	if !ok {
		s.reject(w, r, http.StatusUnauthorized, core.ReasonOIDCInvalid, "bearer")
		return
	}
	var body tokenRequest
	if !decodeStrict(w, r, maxTokenBody, &body) || strings.TrimSpace(body.Role) == "" {
		s.reject(w, r, http.StatusBadRequest, core.ReasonBadRequest, "body")
		return
	}
	res, be := s.h.Exchange.Exchange(r.Context(), raw, core.TokenRequest{
		Role: body.Role, Repositories: body.Repositories, Permissions: body.Permissions,
	})
	if be != nil {
		fail(w, be)
		return
	}
	repos, perms := res.Repositories, map[string]string(res.Permissions)
	if repos == nil {
		repos = []string{}
	}
	if perms == nil {
		perms = map[string]string{}
	}
	writeJSON(w, http.StatusOK, tokenResponse{
		Token: res.Token, ExpiresAt: res.ExpiresAt.UTC().Format(time.RFC3339),
		Repositories: repos, Permissions: perms, PolicyBundle: res.PolicyBundle, AuditID: res.AuditID,
	})
}

func (s *srv) webhooks(w http.ResponseWriter, r *http.Request) {
	if s.h.Webhooks == nil {
		unavailable(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWebhookBody)
	s.h.Webhooks.ServeHTTP(w, r)
}

// lockedDownCSP is the policy of an HTML response that needs no sub-resource, form target or script.
const lockedDownCSP = "default-src 'none'"

func writeHTML(w http.ResponseWriter, page []byte, csp string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", csp)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(page)
}

func (s *srv) onboardStart(w http.ResponseWriter, r *http.Request) {
	if s.h.Onboarding == nil {
		unavailable(w)
		return
	}
	raw, ok := bearer(r)
	if !ok {
		s.reject(w, r, http.StatusUnauthorized, core.ReasonOIDCInvalid, "bearer")
		return
	}
	var body struct {
		Role    string `json:"role"`
		Rotate  bool   `json:"rotate"`
		Promote bool   `json:"promote"`
	}
	if !decodeStrict(w, r, maxOnboardBody, &body) || strings.TrimSpace(body.Role) == "" || (body.Rotate && body.Promote) {
		s.reject(w, r, http.StatusBadRequest, core.ReasonBadRequest, "body")
		return
	}
	if body.Promote {
		if be := s.h.Onboarding.Promote(r.Context(), raw, body.Role); be != nil {
			fail(w, be)
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Promoted bool `json:"promoted"`
		}{true})
		return
	}
	url, be := s.h.Onboarding.Start(r.Context(), raw, body.Role, body.Rotate)
	if be != nil {
		fail(w, be)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		URL string `json:"url"`
	}{url})
}

func (s *srv) onboardPage(w http.ResponseWriter, r *http.Request) {
	if s.h.Onboarding == nil {
		unavailable(w)
		return
	}
	page, be := s.h.Onboarding.Page(r.Context(), r.PathValue("state"))
	if be != nil {
		fail(w, be)
		return
	}
	writeHTML(w, page, s.h.Onboarding.PageCSP())
}

func (s *srv) onboardCallback(w http.ResponseWriter, r *http.Request) {
	if s.h.Onboarding == nil {
		unavailable(w)
		return
	}
	q := r.URL.Query()
	code, state := q.Get("code"), q.Get("state")
	if code == "" || state == "" {
		s.reject(w, r, http.StatusBadRequest, core.ReasonBadRequest, "query")
		return
	}
	if be := s.h.Onboarding.Callback(r.Context(), code, state); be != nil {
		fail(w, be)
		return
	}
	writeHTML(w, []byte("<!doctype html><title>ibroker</title><p>App registered.</p>"), lockedDownCSP)
}

func (s *srv) onboardClaim(w http.ResponseWriter, r *http.Request) {
	if s.h.Onboarding == nil {
		unavailable(w)
		return
	}
	raw, ok := bearer(r)
	if !ok {
		s.reject(w, r, http.StatusForbidden, core.ReasonAgentIdentityInvalid, "bearer")
		return
	}
	var body struct {
		State string `json:"state"`
	}
	if !decodeStrict(w, r, maxOnboardBody, &body) || body.State == "" {
		s.reject(w, r, http.StatusBadRequest, core.ReasonBadRequest, "body")
		return
	}
	c, be := s.h.Onboarding.Claim(r.Context(), raw, body.State)
	if be != nil {
		fail(w, be)
		return
	}
	perms, events := map[string]string(c.Permissions), c.Events
	if perms == nil {
		perms = map[string]string{}
	}
	if events == nil {
		events = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		OwnerID     int64             `json:"owner_id"`
		OwnerLogin  string            `json:"owner_login"`
		Role        string            `json:"role"`
		Rotate      bool              `json:"rotate"`
		KeyRef      string            `json:"key_ref"`
		SecretName  string            `json:"secret_name"`
		Permissions map[string]string `json:"permissions"`
		Events      []string          `json:"events"`
		Enterprise  string            `json:"enterprise"`
	}{c.OwnerID, c.OwnerLogin, c.Role, c.Rotate, c.KeyRef, c.SecretName, perms, events, c.Enterprise})
}

func (s *srv) onboardResult(w http.ResponseWriter, r *http.Request) {
	if s.h.Onboarding == nil {
		unavailable(w)
		return
	}
	raw, ok := bearer(r)
	if !ok {
		s.reject(w, r, http.StatusForbidden, core.ReasonAgentIdentityInvalid, "bearer")
		return
	}
	var body struct {
		State    string `json:"state"`
		AppID    int64  `json:"app_id"`
		ClientID string `json:"client_id"`
		Slug     string `json:"slug"`
		Outcome  string `json:"outcome"`
	}
	if !decodeStrict(w, r, maxOnboardBody, &body) || body.State == "" || body.Outcome == "" {
		s.reject(w, r, http.StatusBadRequest, core.ReasonBadRequest, "body")
		return
	}
	res, be := s.h.Onboarding.Result(r.Context(), raw, onboarding.ResultRequest{
		State: body.State, AppID: body.AppID, ClientID: body.ClientID, Slug: body.Slug, Outcome: body.Outcome,
	})
	if be != nil {
		fail(w, be)
		return
	}
	repos := res.Repositories
	if repos == nil {
		repos = []string{}
	}
	writeJSON(w, http.StatusOK, struct {
		Status       string   `json:"status"`
		InstallURL   string   `json:"install_url"`
		Repositories []string `json:"repositories"`
		Note         string   `json:"note"`
	}{"ok", res.InstallURL, repos, res.Note})
}
