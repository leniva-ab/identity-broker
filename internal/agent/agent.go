// Package agent is the onboarding agent: it runs in the owner's cloud, receives GitHub's
// manifest redirect, claims the state from the broker, imports the App's private key into the
// owner's custody slot and reports the outcome (SPEC §7, §7.1).
package agent

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/oplog"
)

const (
	outcomeImported         = "imported"
	outcomeManifestMismatch = "MANIFEST_MISMATCH"
	outcomeImportFailed     = "IMPORT_FAILED"
	outcomeKeyAppMismatch   = "KEY_APP_MISMATCH"

	// afterClaimTimeout bounds the work that runs once the state is consumed.
	afterClaimTimeout = 2 * time.Minute

	installerRole = "installer"
	maxFieldBytes = 32
	maxKeyBytes   = 16 << 10
	maxFormBytes  = 24 << 10
	maxReplyBytes = 64 << 10
	maxStateBytes = 256
)

// Location is where the agent's owner keeps keys. With nothing set (cloud local) a key
// reference must be a bare name.
type Location struct{ GCPKeyRing, AWSRegion, AWSAccount string }

func (l Location) contains(ref string) bool {
	var rest string
	var ok bool
	switch {
	case l.GCPKeyRing != "":
		rest, ok = strings.CutPrefix(ref, l.GCPKeyRing+"/cryptoKeys/")
	case l.AWSRegion != "" && l.AWSAccount != "":
		rest, ok = strings.CutPrefix(ref, "arn:aws:kms:"+l.AWSRegion+":"+l.AWSAccount+":alias/")
	default:
		rest, ok = ref, true
	}
	return ok && rest != "" && !strings.ContainsAny(rest, "/:")
}

// Config is what the agent is told: its one owner, its broker and where that owner's keys live.
type Config struct {
	OwnerID   int64
	BrokerURL string
	Location  Location
}

// TokenSource returns a fresh cloud identity token for the broker.
type TokenSource func(ctx context.Context) (string, error)

// SCM is the GitHub surface the agent uses; it needs no credential of its own.
type SCM interface {
	core.ManifestAPI
	core.AppAPI
}

// Deps are the agent's collaborators.
type Deps struct {
	Config  Config
	Token   TokenSource
	HTTP    *http.Client
	SCM     SCM
	Custody core.KeyCustody
	Secrets core.SecretStore
	Logger  *slog.Logger
	Now     func() time.Time
}

type handler struct {
	d   Deps
	log *slog.Logger
}

// New returns the agent's routes: GET /callback, GET and POST /import, GET /healthz.
func New(d Deps) http.Handler {
	if d.Now == nil {
		d.Now = time.Now
	}
	hc := &http.Client{Timeout: 30 * time.Second}
	if d.HTTP != nil {
		hc = d.HTTP
	}
	c := *hc
	// The bearer token must not follow a redirect to another host.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	d.HTTP = &c
	h := &handler{d: d, log: oplog.Or(d.Logger)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("GET /callback", h.callback)
	mux.HandleFunc("GET /import", h.importForm)
	mux.HandleFunc("POST /import", h.importUpload)
	return mux
}

type claim struct {
	OwnerID     int64             `json:"owner_id"`
	OwnerLogin  string            `json:"owner_login"`
	Role        string            `json:"role"`
	Rotate      bool              `json:"rotate"`
	KeyRef      string            `json:"key_ref"`
	SecretName  string            `json:"secret_name"`
	Permissions map[string]string `json:"permissions"`
	Events      []string          `json:"events"`
	Enterprise  string            `json:"enterprise"`
}

type result struct {
	State    string `json:"state"`
	AppID    int64  `json:"app_id"`
	ClientID string `json:"client_id"`
	Slug     string `json:"slug"`
	Outcome  string `json:"outcome"`
}

// reply is what the broker may answer to a result: the manual install path, when there is one.
type reply struct {
	InstallURL   string   `json:"install_url"`
	Repositories []string `json:"repositories"`
	Note         string   `json:"note"`
}

func (h *handler) post(ctx context.Context, path string, in, out any) error {
	tok, err := h.d.Token(ctx)
	if err != nil {
		return fmt.Errorf("identity token: %w", err)
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(h.d.Config.BrokerURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.d.HTTP.Do(req)
	if err != nil {
		return errors.New("broker unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil {
		return errors.New("broker reply unreadable")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("broker answered %d", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("broker reply is not json")
	}
	return nil
}

func (h *handler) claim(ctx context.Context, state string) (claim, error) {
	var c claim
	err := h.post(ctx, "/v1/apps/onboarding/claim", map[string]string{"state": state}, &c)
	return c, err
}

// check is the agent's own view of a claim: right owner, a key slot in the owner's own custody
// location and, when there is a webhook secret, the name derived from that slot.
func (h *handler) check(c claim) error {
	switch {
	case c.OwnerID != h.d.Config.OwnerID:
		return errors.New("claim is for another owner")
	case !h.d.Config.Location.contains(c.KeyRef):
		return errors.New("key slot is outside this owner's custody location")
	case c.SecretName != "" && c.SecretName != config.SecretNameForKey(c.KeyRef):
		return errors.New("secret name does not belong to the key slot")
	}
	return nil
}

func (h *handler) callback(w http.ResponseWriter, r *http.Request) {
	code, state := r.URL.Query().Get("code"), r.URL.Query().Get("state")
	if code == "" || state == "" || len(state) > maxStateBytes || len(code) > maxStateBytes {
		writePage(w, http.StatusBadRequest, pageData{Heading: "Bad request", Message: "The callback needs a code and a state."})
		return
	}
	c, err := h.claim(r.Context(), state)
	if err != nil {
		h.log.WarnContext(r.Context(), "claim failed", "error", err.Error())
		writePage(w, http.StatusBadGateway, pageData{Heading: "Claim refused", Message: "The broker did not hand out this onboarding. Nothing was imported."})
		return
	}
	// The state is consumed and GitHub holds the App: a closed tab must not stop the import.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), afterClaimTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	switch err := h.check(c); {
	case err != nil:
		h.finish(w, r, state, result{Outcome: outcomeImportFailed}, err)
	case c.Role == installerRole:
		h.finish(w, r, state, result{Outcome: outcomeImportFailed}, errors.New("the installer App has no manifest flow"))
	default:
		h.finish(w, r, state, h.convertAndImport(ctx, c, code, state), nil)
	}
}

func (h *handler) convertAndImport(ctx context.Context, c claim, code, state string) result {
	res := result{State: state}
	conv, err := h.d.SCM.ConvertManifest(ctx, code)
	// GitHub returns the secrets once; wipe every copy this process holds.
	defer func() {
		clear(conv.PEM)
		clear(conv.WebhookSecret)
		clear(conv.ClientSecret)
	}()
	if err != nil {
		h.log.WarnContext(ctx, "manifest conversion failed", "error", oplog.Class(err))
		res.Outcome = outcomeImportFailed
		return res
	}
	res.AppID, res.ClientID, res.Slug = conv.AppID, conv.ClientID, conv.Slug
	if conv.OwnerID != c.OwnerID || !maps.Equal(conv.Permissions, c.Permissions) || !sameSet(conv.Events, c.Events) {
		res.Outcome = outcomeManifestMismatch
		return res
	}
	der, err := pemToPKCS8(conv.PEM)
	defer clear(der)
	if err != nil {
		res.Outcome = outcomeImportFailed
		return res
	}
	if err := h.importKey(ctx, c, der, conv.WebhookSecret); err != nil {
		h.log.WarnContext(ctx, "import failed", "role", c.Role, "error", oplog.Class(err))
		res.Outcome = outcomeImportFailed
		return res
	}
	res.Outcome = outcomeImported
	return res
}

// importKey puts the webhook secret first, so a failure leaves the slot empty and the
// onboarding retryable, then the key. It refuses a slot that is not empty.
func (h *handler) importKey(ctx context.Context, c claim, der, webhookSecret []byte) error {
	ks, err := h.d.Custody.Describe(ctx, c.KeyRef)
	if err != nil {
		return fmt.Errorf("describe slot: %w", err)
	}
	if ks != core.KeyEmpty {
		return errors.New("slot is not empty")
	}
	if c.SecretName != "" {
		secret := bytes.Clone(webhookSecret)
		defer clear(secret)
		if err := h.d.Secrets.Put(ctx, c.SecretName, secret); err != nil {
			return fmt.Errorf("put webhook secret: %w", err)
		}
	}
	if err := h.d.Custody.Import(ctx, c.KeyRef, der); err != nil {
		return fmt.Errorf("import key: %w", err)
	}
	return nil
}

// finish reports res to the broker and renders the done page. cause is why the agent refused
// before converting anything.
func (h *handler) finish(w http.ResponseWriter, r *http.Request, state string, res result, cause error) {
	res.State = state
	ctx := context.WithoutCancel(r.Context())
	if cause != nil {
		h.log.WarnContext(ctx, "claim refused by the agent", "error", cause.Error())
	}
	var rep reply
	if err := h.post(ctx, "/v1/apps/onboarding/result", res, &rep); err != nil {
		h.log.WarnContext(ctx, "result report failed", "outcome", res.Outcome, "error", err.Error())
		writePage(w, http.StatusBadGateway, pageData{
			Heading: "Result not reported", Message: "Outcome " + res.Outcome + ", but the broker did not accept the report. Check the broker's audit log.",
		})
		return
	}
	h.log.InfoContext(ctx, "onboarding finished", "outcome", res.Outcome, "app_id", res.AppID)
	status := http.StatusOK
	switch res.Outcome {
	case outcomeManifestMismatch:
		status = http.StatusUnprocessableEntity
	case outcomeImportFailed:
		status = http.StatusInternalServerError
	}
	d := pageData{Heading: "Onboarding: " + res.Outcome, Message: "Outcome: " + res.Outcome + "."}
	switch res.Outcome {
	case outcomeImported:
		d.Message = "Outcome: imported. The App's key is in your custody and the broker verified it."
		d.InstallURL, d.Repositories, d.Note = safeURL(rep.InstallURL), rep.Repositories, rep.Note
	default:
		d.Message += " Nothing was registered. Delete the App in GitHub and ask your operator to reset the slot."
	}
	writePage(w, status, d)
}

// safeURL keeps only https links, so a broker answer cannot put a script URL on the page.
func safeURL(u string) string {
	if strings.HasPrefix(u, "https://") {
		return u
	}
	return ""
}

func (h *handler) importForm(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" || len(state) > maxStateBytes {
		writePage(w, http.StatusBadRequest, pageData{Heading: "Bad request", Message: "The import page needs a state."})
		return
	}
	writePage(w, http.StatusOK, pageData{Form: true, State: state})
}

// importUpload takes the installer App's key (SPEC §7.1). The form is read before the state is
// claimed, so a malformed upload does not burn the state. The key stays in memory only.
func (h *handler) importUpload(w http.ResponseWriter, r *http.Request) {
	state := r.URL.Query().Get("state")
	if state == "" || len(state) > maxStateBytes {
		writePage(w, http.StatusBadRequest, pageData{Heading: "Bad request", Message: "The import page needs a state."})
		return
	}
	appID, keyPEM, status, err := readUpload(w, r)
	defer clear(keyPEM)
	if err != nil {
		writePage(w, status, pageData{Heading: "Upload refused", Message: "Upload refused: " + err.Error() + ". Nothing was imported."})
		return
	}
	c, err := h.claim(r.Context(), state)
	if err != nil {
		h.log.WarnContext(r.Context(), "claim failed", "error", err.Error())
		writePage(w, http.StatusBadGateway, pageData{Heading: "Claim refused", Message: "The broker did not hand out this onboarding. Nothing was imported."})
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), afterClaimTimeout)
	defer cancel()
	r = r.WithContext(ctx)
	if cause := h.check(c); cause != nil {
		h.finish(w, r, state, result{Outcome: outcomeImportFailed}, cause)
		return
	}
	if c.Role != installerRole || c.Enterprise == "" {
		h.finishBad(w, r, state, outcomeImportFailed, "This state is not an installer onboarding.")
		return
	}
	res, msg := h.verifyAndImport(ctx, c, appID, keyPEM)
	if msg != "" {
		h.finishBad(w, r, state, res.Outcome, msg)
		return
	}
	h.finish(w, r, state, res, nil)
}

// finishBad reports a refused upload and answers 400 with msg.
func (h *handler) finishBad(w http.ResponseWriter, r *http.Request, state, outcome, msg string) {
	h.log.WarnContext(r.Context(), "upload refused", "reason", msg)
	if err := h.post(context.WithoutCancel(r.Context()), "/v1/apps/onboarding/result", result{State: state, Outcome: outcome}, &reply{}); err != nil {
		h.log.WarnContext(r.Context(), "result report failed", "error", err.Error())
	}
	writePage(w, http.StatusBadRequest, pageData{Heading: "Upload refused", Message: msg + " Nothing was imported."})
}

// verifyAndImport proves with the key itself that it belongs to an App of the registered
// enterprise, and only then imports it. A non-empty message means refused.
func (h *handler) verifyAndImport(ctx context.Context, c claim, appID int64, keyPEM []byte) (result, string) {
	res := result{Outcome: outcomeImportFailed}
	der, err := pemToPKCS8(keyPEM)
	defer clear(der)
	if err != nil {
		return res, "The file is not an RSA 2048 private key in PEM form."
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	rk, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return res, "The file is not an RSA 2048 private key in PEM form."
	}
	jwt, err := core.BuildAppJWT(ctx, localSigner{rk}, "", appID, h.d.Now())
	if err != nil {
		return res, "The key could not sign."
	}
	info, err := h.d.SCM.AppForJWT(ctx, jwt)
	if errors.Is(err, core.ErrUnauthorized) {
		res.Outcome = outcomeKeyAppMismatch
		return res, "GitHub did not accept this key for that App ID."
	}
	if err != nil {
		return res, "GitHub could not check this key."
	}
	if info.ID != appID || info.OwnerType != "Enterprise" || info.OwnerSlug == "" || info.OwnerSlug != c.Enterprise {
		res.Outcome = outcomeManifestMismatch
		return res, "That App is not owned by the registered enterprise."
	}
	if err := h.importKey(ctx, c, der, nil); err != nil {
		h.log.WarnContext(ctx, "import failed", "role", c.Role, "error", oplog.Class(err))
		return res, "The key could not be imported."
	}
	return result{Outcome: outcomeImported, AppID: info.ID, ClientID: info.ClientID, Slug: info.Slug}, ""
}

// readUpload streams the multipart form so the key never touches disk. It returns the HTTP
// status to answer with when it fails.
func readUpload(w http.ResponseWriter, r *http.Request) (int64, []byte, int, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		return 0, nil, http.StatusBadRequest, errors.New("expected a multipart form")
	}
	var appID int64
	var key []byte
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			clear(key)
			return 0, nil, tooLarge(err), errors.New("the form could not be read")
		}
		var limit int64
		switch p.FormName() {
		case "app_id":
			limit = maxFieldBytes
		case "key":
			limit = maxKeyBytes
		default:
			clear(key)
			return 0, nil, http.StatusBadRequest, errors.New("unexpected form field")
		}
		b, err := io.ReadAll(io.LimitReader(p, limit+1))
		if err != nil || int64(len(b)) > limit {
			clear(b)
			clear(key)
			return 0, nil, tooLarge(err), errors.New("a form field is too large")
		}
		if p.FormName() == "key" {
			key = b
			continue
		}
		appID, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	if appID <= 0 || len(key) == 0 {
		clear(key)
		return 0, nil, http.StatusBadRequest, errors.New("give the App ID and the key file")
	}
	return appID, key, 0, nil
}

func tooLarge(err error) int {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}
