package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
)

const (
	deliveryTTL      = 7 * 24 * time.Hour
	maxDeliveryIDLen = 128
	signaturePrefix  = "sha256="
	// workTimeout bounds the work of one delivery, which runs detached from the request.
	workTimeout = 60 * time.Second
)

// Minter mints a short-lived installation token for one repository, for the broker's own jobs.
type Minter interface {
	MintInternal(ctx context.Context, ownerID int64, role string, repoIDs []int64, perms core.Permissions) (core.Token, error)
	// InstallationRepos lists the repositories an in-broker role's App is installed on.
	InstallationRepos(ctx context.Context, ownerID int64, role string) ([]core.Repo, error)
}

// SCM is what the webhook jobs need from GitHub.
type SCM interface {
	core.PRAPI
	core.DeployAPI
	core.RulesetAPI
	RevokeToken(ctx context.Context, token string) error
}

// Deps are the collaborators of a Router. Now and NewID default to the wall clock and random IDs.
type Deps struct {
	Bundles map[int64]*policy.Bundle
	Config  *config.Config
	Store   core.StateStore
	Audit   core.AuditLog
	Secrets core.SecretStore
	SCM     SCM
	Minter  Minter
	Now     func() time.Time
	NewID   func() string
	// Logger takes operational log lines; nil drops them.
	Logger *slog.Logger
}

// Router verifies webhooks and dispatches them by the role of the App that received them.
type Router struct {
	d     Deps
	cache secretCache
}

// New returns a Router.
func New(d Deps) *Router {
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.NewID == nil {
		d.NewID = randomID
	}
	d.Logger = oplog.Or(d.Logger)
	return &Router{d: d}
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// event is the part of a webhook payload the router reads. It is a hint, never evidence.
type event struct {
	Action       string `json:"action"`
	Installation struct {
		AppID   int64 `json:"app_id"`
		Account struct {
			ID int64 `json:"id"`
		} `json:"account"`
	} `json:"installation"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		Owner    struct {
			ID int64 `json:"id"`
		} `json:"owner"`
	} `json:"repository"`
	Organization struct {
		ID int64 `json:"id"`
	} `json:"organization"`
	Environment           string `json:"environment"`
	DeploymentCallbackURL string `json:"deployment_callback_url"`
	Deployment            struct {
		ID int64 `json:"id"`
	} `json:"deployment"`
	RepositoryRuleset struct {
		ID int64 `json:"id"`
	} `json:"repository_ruleset"`
	RepositoriesAdded []struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repositories_added"`
	PullRequest struct {
		Number int  `json:"number"`
		Draft  bool `json:"draft"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
	} `json:"pull_request"`
}

type delivery struct {
	id, event string
	reg       core.Registration
	ev        event
}

func (rt *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		rt.reject(w, r.Context(), http.StatusMethodNotAllowed, core.ReasonBadRequest, "method")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		rt.reject(w, r.Context(), http.StatusBadRequest, core.ReasonBadRequest, "body")
		return
	}
	reg, stage, outage := rt.verify(r, body)
	if outage {
		rt.reject(w, r.Context(), http.StatusServiceUnavailable, core.ReasonStoreUnavailable, stage)
		return
	}
	if stage != "" {
		rt.reject(w, r.Context(), http.StatusUnauthorized, core.ReasonWebhookSignatureInvalid, stage)
		return
	}

	// GitHub does not retry on 200, so a verified webhook always gets one and the work finishes
	// even if GitHub hangs up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), workTimeout)
	defer cancel()
	defer func() {
		w.WriteHeader(http.StatusOK)
	}()
	d := delivery{id: r.Header.Get("X-GitHub-Delivery"), event: r.Header.Get("X-GitHub-Event"), reg: reg}
	if reg.Status == "pending" {
		// The App of a rotation is signed for but serves nothing until it is promoted.
		rt.record(ctx, d, "pending", "registration", nil)
		return
	}
	if d.id == "" || len(d.id) > maxDeliveryIDLen {
		rt.record(ctx, d, "ignored", "delivery", nil)
		return
	}
	fresh, err := rt.d.Store.Reserve(ctx, "delivery", d.id, rt.d.Now().Add(deliveryTTL))
	if err != nil {
		rt.record(ctx, d, "error", "dedupe", err)
		return
	}
	if !fresh {
		rt.record(ctx, d, "duplicate", "dedupe", nil)
		return
	}
	if err := json.Unmarshal(body, &d.ev); err != nil {
		rt.record(ctx, d, "ignored", "payload", nil)
		return
	}
	if d.ev.ownerID() != reg.OwnerID {
		rt.record(ctx, d, "ignored", "owner", nil)
		return
	}
	switch reg.Role {
	case "deps-approve":
		rt.deps(ctx, d)
	case "deploy-gate":
		rt.deployGate(ctx, d)
	case "org-admin":
		rt.guardrail(ctx, d)
	default:
		rt.record(ctx, d, "ignored", "role", nil)
	}
}

// verify returns the registration the signature belongs to, or the failed stage for the audit.
// outage is true when a store or secret lookup failed for a reason other than a missing entry,
// so the caller can retry instead of being told its signature is wrong. A pending registration
// verifies like a live one; the caller decides what it may do.
func (rt *Router) verify(r *http.Request, body []byte) (reg core.Registration, stage string, outage bool) {
	appID, err := strconv.ParseInt(r.Header.Get("X-GitHub-Hook-Installation-Target-ID"), 10, 64)
	if err != nil || appID <= 0 {
		return core.Registration{}, "app_header", false
	}
	reg, found, err := rt.d.Store.GetRegistrationByAppID(r.Context(), appID)
	if err != nil {
		return core.Registration{}, "registration", true
	}
	if !found || (reg.Status != "registered" && reg.Status != "pending") {
		return core.Registration{}, "registration", false
	}
	name := config.SecretNameForKey(reg.KeyRef)
	secret, cached, err := rt.secret(r.Context(), name, false)
	if err != nil && !errors.Is(err, core.ErrNotFound) {
		return core.Registration{}, "secret", true
	}
	if err != nil {
		return core.Registration{}, "secret", false
	}
	sig := r.Header.Get("X-Hub-Signature-256")
	got, err := hex.DecodeString(strings.TrimPrefix(sig, signaturePrefix))
	if !strings.HasPrefix(sig, signaturePrefix) || err != nil {
		return core.Registration{}, "signature", false
	}
	if !validMAC(secret, body, got) && cached {
		// The secret may have rotated since it was cached: one fresh read per delivery.
		secret, _, err = rt.secret(r.Context(), name, true)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return core.Registration{}, "secret", true
		}
		if err != nil {
			return core.Registration{}, "secret", false
		}
	}
	if !validMAC(secret, body, got) {
		return core.Registration{}, "signature", false
	}
	return reg, "", false
}

func validMAC(secret, body, got []byte) bool {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// reject answers with the error envelope of SPEC §11.1. The stage stays in the audit record.
func (rt *Router) reject(w http.ResponseWriter, ctx context.Context, status int, reason core.Reason, stage string) {
	id := rt.d.NewID()
	rt.write(context.WithoutCancel(ctx), core.AuditRecord{
		ID: id, Time: rt.d.Now(), Kind: "webhook", Decision: "deny", Reason: string(reason),
		Detail: map[string]any{"outcome": "rejected", "check": stage},
	})
	oplog.Deny(rt.d.Logger, id, core.Deny(status, reason), "", 0)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Reason  string `json:"reason"`
		AuditID string `json:"audit_id"`
	}{string(reason), id})
}

// record audits the outcome of a verified delivery. cause is kept out of the record: an API
// error text may carry request details.
func (rt *Router) record(ctx context.Context, d delivery, outcome, check string, cause error) {
	detail := map[string]any{"outcome": outcome, "check": check, "delivery": d.id, "event": d.event, "action": d.ev.Action}
	if d.ev.PullRequest.Number != 0 {
		detail["pull_request"] = d.ev.PullRequest.Number
	}
	if cause != nil {
		detail["error"] = true
	}
	decision := "none"
	if outcome == "approved" {
		decision = "allow"
	}
	rec := core.AuditRecord{
		ID: rt.d.NewID(), Time: rt.d.Now(), Kind: "webhook", Decision: decision, Role: d.reg.Role,
		OwnerID: d.reg.OwnerID, Detail: detail,
	}
	if d.ev.Repository.ID != 0 {
		rec.RepositoryIDs = []int64{d.ev.Repository.ID}
	}
	if b := rt.d.Bundles[d.reg.OwnerID]; b != nil {
		rec.BundleSHA = "sha256:" + b.SHA256
	}
	if cause != nil {
		oplog.Failure(rt.d.Logger, "delivery work failed", rec.ID, cause,
			"check", check, "role", d.reg.Role, "owner_id", d.reg.OwnerID, "delivery", d.id)
	}
	rt.write(ctx, rec)
}

// write stores an audit record; a failed write is logged because nothing else can report it.
func (rt *Router) write(ctx context.Context, rec core.AuditRecord) {
	if err := rt.d.Audit.Write(ctx, rec); err != nil {
		oplog.Failure(rt.d.Logger, "audit write failed", rec.ID, err, "kind", rec.Kind)
	}
}

// ownerID is the account the event belongs to. Only installation events carry
// installation.account; the others send installation as {id, node_id} only.
func (e event) ownerID() int64 {
	switch {
	case e.Installation.Account.ID != 0:
		return e.Installation.Account.ID
	case e.Repository.Owner.ID != 0:
		return e.Repository.Owner.ID
	default:
		return e.Organization.ID
	}
}
