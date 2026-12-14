package webhook_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/custody/fake"
	"github.com/leniva-ab/identity-broker/internal/exchange"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	"github.com/leniva-ab/identity-broker/internal/policy"
	scmgh "github.com/leniva-ab/identity-broker/internal/scm/github"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	store "github.com/leniva-ab/identity-broker/internal/store/memory"
	"github.com/leniva-ab/identity-broker/internal/webhook"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
)

const (
	ownerID     = int64(9000001)
	depsAppID   = int64(100)
	mergeAppID  = int64(101)
	authorAppID = int64(102)
	botID       = int64(49699333)
	repoID      = int64(3000001)
	repoName    = "leniva-ab/service-a"
	headSHA     = "1111111111111111111111111111111111111111"
)

var (
	keyOnce sync.Once
	keyVal  *rsa.PrivateKey
)

func sharedKey(t *testing.T) *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		keyVal = k
	})
	return keyVal
}

type fx struct {
	t      *testing.T
	gh     *fakegh.Server
	st     *store.Store
	au     *memory.Audit
	bundle *policy.Bundle
	cfg    *config.Config
	secret []byte
	rt     *webhook.Router
	svc    *exchange.Service
	seq    int
	logBuf *bytes.Buffer
	// afterFiles runs once the PR files were listed, to move the PR under the router.
	afterFiles          func()
	storeErr, secretErr error
	secrets             *secretsmem.Secrets
	// now is the router's clock when set; secretReads lists the names read from the secret store.
	now         func() time.Time
	secretReads []string
	// workDeadline is the deadline of the context the delivery work ran under.
	workDeadline    time.Time
	workHasDeadline bool
}

// ctxStore records the context of the dedupe reservation, which runs in the background work.
type ctxStore struct {
	core.StateStore
	f *fx
}

func (c ctxStore) GetRegistrationByAppID(ctx context.Context, appID int64) (core.Registration, bool, error) {
	if c.f.storeErr != nil {
		return core.Registration{}, false, c.f.storeErr
	}
	return c.StateStore.GetRegistrationByAppID(ctx, appID)
}

// hookSCM lets a test change GitHub's state between two reads of the same delivery.
type hookSCM struct {
	webhook.SCM
	f *fx
}

func (h hookSCM) ListPRFiles(ctx context.Context, token, repo string, n int) ([]core.PRFile, error) {
	files, err := h.SCM.ListPRFiles(ctx, token, repo, n)
	if h.f.afterFiles != nil {
		h.f.afterFiles()
	}
	return files, err
}

type flakySecrets struct {
	core.SecretStore
	f *fx
}

func (s flakySecrets) Get(ctx context.Context, name string) ([]byte, error) {
	s.f.secretReads = append(s.f.secretReads, name)
	if s.f.secretErr != nil {
		return nil, s.f.secretErr
	}
	return s.SecretStore.Get(ctx, name)
}

func (c ctxStore) Reserve(ctx context.Context, kind, key string, exp time.Time) (bool, error) {
	if kind == "delivery" {
		c.f.workDeadline, c.f.workHasDeadline = ctx.Deadline()
	}
	return c.StateStore.Reserve(ctx, kind, key, exp)
}

func newFx(t *testing.T) *fx { return newFxLogged(t, false) }

func newFxLogged(t *testing.T, logged bool) *fx {
	t.Helper()
	f := &fx{t: t, gh: fakegh.New(t), st: store.NewStore(), au: memory.NewAudit()}
	if logged {
		f.logBuf = &bytes.Buffer{}
	}
	b, err := policy.LoadDir("../policy/testdata/valid")
	if err != nil {
		t.Fatal(err)
	}
	b.SHA256 = strings.Repeat("ab", 32)
	b.Policies["deps-approve"].Rules[0].Targets = policy.Targets{Kind: policy.TargetListed,
		Repositories: []policy.RepoRef{{ID: repoID, Name: "service-a"}}}
	f.bundle = b
	f.cfg = &config.Config{Owners: []config.OwnerConfig{{OwnerID: ownerID, Login: "leniva-ab"}}, DepsAuthorUserIDs: []int64{botID}}

	kc := fake.New()
	priv := sharedKey(t)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	f.secret = make([]byte, 24)
	_, _ = rand.Read(f.secret)
	secrets := secretsmem.NewSecrets()
	f.secrets = secrets
	ctx := context.Background()
	for i, role := range []string{"deps-approve", "deps-merge", "pr-author", "deploy-gate", "org-admin"} {
		appID, inst := int64(100+i), int64(9100+i)
		ref := config.KeyRef(ownerID, role)
		kc.Create(ref)
		if err := kc.Import(ctx, ref, der); err != nil {
			t.Fatal(err)
		}
		f.gh.TrustAppKey(appID, &priv.PublicKey)
		f.gh.AddInstallation(appID, inst, ownerID)
		f.gh.AddRepo(inst, core.Repo{ID: repoID, OwnerID: ownerID, Name: "service-a", FullName: repoName})
		f.gh.AddRepo(inst, core.Repo{ID: 3000002, OwnerID: ownerID, Name: "service-b", FullName: "leniva-ab/service-b"})
		if err := f.st.PutRegistration(ctx, core.Registration{
			OwnerID: ownerID, Role: role, AppID: appID, KeyRef: ref, Slug: "leniva-ab-" + role, Status: "registered",
		}); err != nil {
			t.Fatal(err)
		}
		_ = secrets.Put(ctx, config.SecretNameForKey(ref), f.secret)
	}
	scm := scmgh.New(f.gh.URL, http.DefaultClient)
	f.svc = exchange.New(exchange.Deps{
		Bundles: map[int64]*policy.Bundle{ownerID: b}, Config: f.cfg, Custody: kc, Store: f.st, Audit: f.au, SCM: scm,
	})
	var lg *slog.Logger
	if f.logBuf != nil {
		lg = oplog.New(f.logBuf)
	}
	f.rt = webhook.New(webhook.Deps{
		Bundles: map[int64]*policy.Bundle{ownerID: b}, Config: f.cfg, Store: ctxStore{f.st, f}, Audit: f.au,
		Secrets: flakySecrets{secrets, f}, SCM: hookSCM{scm, f}, Minter: f.svc, Logger: lg,
		Now: func() time.Time {
			if f.now != nil {
				return f.now()
			}
			return time.Now()
		},
	})
	return f
}

const goModBump = "@@ -5,7 +5,7 @@ go 1.22\n \n require (\n-\tgithub.com/x/y v1.2.3\n+\tgithub.com/x/y v1.2.4\n )\n"

func (f *fx) addPR(mut func(*core.PullRequest, *[]core.PRFile, *[]int64)) {
	pr := core.PullRequest{Number: 7, NodeID: "PR_node_7", HeadSHA: headSHA, State: "open", HeadRef: "dependabot/go_modules/x",
		BaseRef: "main", AuthorLogin: "dependabot[bot]", AuthorID: botID, AuthorType: "Bot"}
	files := []core.PRFile{{Filename: "go.mod", Status: "modified", Patch: goModBump}, {Filename: "go.sum", Status: "modified", Patch: goSumOK}}
	authors := []int64{botID, botID}
	if mut != nil {
		mut(&pr, &files, &authors)
	}
	f.gh.AddPR(repoName, pr, files, authors)
}

type opts struct {
	action, event, delivery, sig string
	appID                        string
	noSig, method                bool
	owner                        int64
	sha                          string
	draft                        bool
	repo                         int64
	secret                       []byte
}

func (f *fx) payload(o opts) []byte {
	if o.action == "" {
		o.action = "opened"
	}
	if o.owner == 0 {
		o.owner = ownerID
	}
	if o.sha == "" {
		o.sha = headSHA
	}
	if o.repo == 0 {
		o.repo = repoID
	}
	b, _ := json.Marshal(map[string]any{
		"action":       o.action,
		"installation": map[string]any{"id": 9100},
		"repository":   map[string]any{"id": o.repo, "full_name": repoName, "owner": map[string]any{"id": o.owner}},
		"pull_request": map[string]any{"number": 7, "draft": o.draft, "head": map[string]any{"sha": o.sha}},
	})
	return b
}

func sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func (f *fx) send(o opts) *httptest.ResponseRecorder {
	body := f.payload(o)
	return f.sendBody(o, body)
}

func (f *fx) sendBody(o opts, body []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	method := http.MethodPost
	if o.method {
		method = http.MethodGet
	}
	r := httptest.NewRequest(method, "/v1/webhooks/github", bytes.NewReader(body))
	if o.appID == "" {
		o.appID = strconv.FormatInt(depsAppID, 10)
	}
	if o.delivery == "" {
		f.seq++
		o.delivery = "delivery-" + strconv.Itoa(f.seq)
	}
	if o.event == "" {
		o.event = "pull_request"
	}
	secret := o.secret
	if secret == nil {
		secret = f.secret
	}
	if o.appID != "-" {
		r.Header.Set("X-GitHub-Hook-Installation-Target-ID", o.appID)
	}
	r.Header.Set("X-GitHub-Delivery", o.delivery)
	r.Header.Set("X-GitHub-Event", o.event)
	switch {
	case o.noSig:
	case o.sig != "":
		r.Header.Set("X-Hub-Signature-256", o.sig)
	default:
		r.Header.Set("X-Hub-Signature-256", sign(secret, body))
	}
	w := httptest.NewRecorder()
	f.rt.ServeHTTP(w, r)
	return w
}

func (f *fx) writes() (reviews, graphql int) {
	for _, r := range f.gh.Requests() {
		switch {
		case r.Method == "POST" && strings.HasSuffix(r.Path, "/reviews"):
			reviews++
		case r.Method == "POST" && r.Path == "/graphql":
			graphql++
		}
	}
	return
}

func (f *fx) webhookRecords() []core.AuditRecord {
	var out []core.AuditRecord
	for _, r := range f.au.Records() {
		if r.Kind == "webhook" {
			out = append(out, r)
		}
	}
	return out
}

func (f *fx) lastOutcome() (string, string) {
	rs := f.webhookRecords()
	if len(rs) == 0 {
		f.t.Fatal("no webhook audit record")
	}
	d := rs[len(rs)-1].Detail
	o, _ := d["outcome"].(string)
	c, _ := d["check"].(string)
	return o, c
}

func (f *fx) allTokensRevoked() bool {
	for _, tok := range f.gh.IssuedTokens() {
		if f.gh.TokenValid(tok) {
			return false
		}
	}
	return true
}

func TestSignature(t *testing.T) {
	for _, c := range []struct {
		name  string
		o     opts
		setup func(*fx)
	}{
		{name: "bad signature", o: opts{sig: "sha256=" + strings.Repeat("0", 64)}},
		{name: "missing signature", o: opts{noSig: true}},
		{name: "not hex", o: opts{sig: "sha256=zz"}},
		{name: "wrong prefix", o: opts{sig: "sha1=" + strings.Repeat("0", 40)}},
		{name: "wrong secret", o: opts{secret: []byte("another-secret-value")}},
		{name: "unknown app", o: opts{appID: "999"}},
		{name: "missing app header", o: opts{appID: "-"}},
		{name: "non numeric app", o: opts{appID: "abc"}},
		{name: "negative app", o: opts{appID: "-5"}},
		{name: "unregistered app", setup: func(f *fx) {
			_ = f.st.PutRegistration(context.Background(), core.Registration{OwnerID: ownerID, Role: "deps-approve", AppID: depsAppID,
				KeyRef: config.KeyRef(ownerID, "deps-approve"), Status: "IMPORT_FAILED"})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.addPR(nil)
			if c.setup != nil {
				c.setup(f)
			}
			w := f.send(c.o)
			if w.Code != 401 {
				t.Fatalf("status=%d, want 401", w.Code)
			}
			var body map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["reason"] != "WEBHOOK_SIGNATURE_INVALID" || body["audit_id"] == "" || len(body) != 2 {
				t.Fatalf("body=%v", body)
			}
			if n := len(f.gh.IssuedTokens()); n != 0 {
				t.Fatalf("%d tokens minted for an unverified webhook", n)
			}
		})
	}

	t.Run("valid signature is accepted", func(t *testing.T) {
		f := newFx(t)
		f.addPR(nil)
		if w := f.send(opts{}); w.Code != 200 {
			t.Fatalf("status=%d", w.Code)
		}
	})
	t.Run("GET is refused", func(t *testing.T) {
		f := newFx(t)
		if w := f.send(opts{method: true}); w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("status=%d", w.Code)
		}
	})
}

func TestVerifiedWorkRunsUnderADeadline(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	before := time.Now()
	if w := f.send(opts{}); w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	if !f.workHasDeadline {
		t.Fatal("background work has no deadline")
	}
	if d := f.workDeadline.Sub(before); d <= 0 || d > 61*time.Second {
		t.Fatalf("deadline in %v, want within 60s", d)
	}
}

func TestOutagesAre503NotSignatureErrors(t *testing.T) {
	boom := fmt.Errorf("%w: down", core.ErrUnavailable)
	for _, c := range []struct {
		name  string
		setup func(*fx)
		want  int
		code  string
	}{
		{"store outage", func(f *fx) { f.storeErr = boom }, 503, "STORE_UNAVAILABLE"},
		{"secret store outage", func(f *fx) { f.secretErr = boom }, 503, "STORE_UNAVAILABLE"},
		{"secret missing", func(f *fx) { f.secretErr = fmt.Errorf("x: %w", core.ErrNotFound) }, 401, "WEBHOOK_SIGNATURE_INVALID"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.addPR(nil)
			c.setup(f)
			w := f.send(opts{})
			var body map[string]string
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if w.Code != c.want || body["reason"] != c.code || body["audit_id"] == "" {
				t.Fatalf("%d %v", w.Code, body)
			}
			if n := len(f.gh.IssuedTokens()); n != 0 {
				t.Fatalf("%d tokens minted", n)
			}
		})
	}
}

func TestPendingAppIsVerifiedButNotDispatched(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	ctx := context.Background()
	live, _, _ := f.st.GetRegistration(ctx, ownerID, "deps-approve")
	const nextApp = int64(900)
	pend := live
	pend.Role, pend.AppID, pend.Status = core.PendingRole("deps-approve"), nextApp, "pending"
	pend.KeyRef = live.KeyRef + "-next"
	if err := f.st.PutRegistration(ctx, pend); err != nil {
		t.Fatal(err)
	}
	_ = f.secrets.Put(ctx, config.SecretNameForKey(pend.KeyRef), []byte("pending-slot-secret"))

	w := f.send(opts{appID: strconv.FormatInt(nextApp, 10), secret: []byte("pending-slot-secret")})
	if w.Code != 200 {
		t.Fatalf("pending delivery: %d", w.Code)
	}
	if o, c := f.lastOutcome(); o != "pending" || c != "registration" {
		t.Fatalf("outcome %s/%s", o, c)
	}
	if n := len(f.gh.IssuedTokens()); n != 0 {
		t.Fatalf("pending App minted %d tokens", n)
	}
	// The live App's secret does not sign for the pending App.
	if w := f.send(opts{appID: strconv.FormatInt(nextApp, 10)}); w.Code != 401 {
		t.Fatalf("wrong secret for pending App: %d", w.Code)
	}
}

func TestWebhookFailuresAreLogged(t *testing.T) {
	f := newFxLogged(t, true)
	f.addPR(nil)
	w := f.send(opts{sig: "sha256=" + strings.Repeat("0", 64)})
	var body map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &body)
	if line := f.logBuf.String(); w.Code != 401 || !strings.Contains(line, `"audit_id":"`+body["audit_id"]+`"`) ||
		!strings.Contains(line, "WEBHOOK_SIGNATURE_INVALID") {
		t.Fatalf("reject log: %s", line)
	}

	f = newFxLogged(t, true)
	f.gate(func(o *gateOpts) { o.failPath = gateRunURL })
	line := f.logBuf.String()
	if !strings.Contains(line, "deployment answer failed") || !strings.Contains(line, `"error_class"`) {
		t.Fatalf("answer failure not logged: %q", line)
	}
}

func TestDedupe(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	if w := f.send(opts{delivery: "same"}); w.Code != 200 {
		t.Fatalf("first=%d", w.Code)
	}
	mints := len(f.gh.IssuedTokens())
	rv, gq := f.writes()
	if rv != 1 || gq != 1 {
		t.Fatalf("first delivery: reviews=%d graphql=%d", rv, gq)
	}
	if w := f.send(opts{delivery: "same"}); w.Code != 200 {
		t.Fatalf("second=%d", w.Code)
	}
	if rv, gq = f.writes(); rv != 1 || gq != 1 || len(f.gh.IssuedTokens()) != mints {
		t.Fatalf("duplicate acted: reviews=%d graphql=%d tokens=%d->%d", rv, gq, mints, len(f.gh.IssuedTokens()))
	}
	if o, _ := f.lastOutcome(); o != "duplicate" {
		t.Fatalf("outcome=%q", o)
	}
	t.Run("a bad signature does not reserve the delivery", func(t *testing.T) {
		f := newFx(t)
		f.addPR(nil)
		if w := f.send(opts{delivery: "d9", sig: "sha256=" + strings.Repeat("0", 64)}); w.Code != 401 {
			t.Fatalf("status=%d", w.Code)
		}
		if w := f.send(opts{delivery: "d9"}); w.Code != 200 {
			t.Fatal(w.Code)
		}
		if rv, _ := f.writes(); rv != 1 {
			t.Fatalf("reviews=%d", rv)
		}
	})
	t.Run("bad delivery id", func(t *testing.T) {
		f := newFx(t)
		f.addPR(nil)
		if w := f.send(opts{delivery: strings.Repeat("x", 129)}); w.Code != 200 {
			t.Fatal(w.Code)
		}
		if rv, _ := f.writes(); rv != 0 {
			t.Fatalf("reviews=%d", rv)
		}
	})
}

func TestDepsApproveAndMerge(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	if w := f.send(opts{}); w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	var review, gql map[string]any
	for _, r := range f.gh.Requests() {
		b, _ := r.Body.(map[string]any)
		switch {
		case r.Method == "POST" && r.Path == "/repos/leniva-ab/service-a/pulls/7/reviews":
			review = b
		case r.Method == "POST" && r.Path == "/graphql":
			gql = b
		}
	}
	if review["event"] != "APPROVE" || review["commit_id"] != headSHA {
		t.Fatalf("review=%v", review)
	}
	vars, _ := gql["variables"].(map[string]any)
	if !strings.Contains(gql["query"].(string), "enablePullRequestAutoMerge") || vars["id"] != "PR_node_7" || vars["method"] != "SQUASH" {
		t.Fatalf("graphql=%v", gql)
	}
	if o, _ := f.lastOutcome(); o != "approved" {
		t.Fatalf("outcome=%q", o)
	}
	if !f.allTokensRevoked() {
		t.Fatal("an internal token outlived the handler")
	}
	var tokens int
	for _, r := range f.au.Records() {
		if r.Kind == "token" {
			tokens++
			if r.Detail["source"] != "webhook" || len(r.RepositoryIDs) != 1 || r.RepositoryIDs[0] != repoID {
				t.Fatalf("token audit=%+v", r)
			}
		}
	}
	if tokens != 3 {
		t.Fatalf("token audit records=%d, want 3 (read, approve, merge)", tokens)
	}
}

func TestDepsNoAction(t *testing.T) {
	for _, c := range []struct {
		name  string
		o     opts
		pr    func(*core.PullRequest, *[]core.PRFile, *[]int64)
		setup func(*fx)
		check string
	}{
		{name: "api author is a human", check: "author", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) {
			p.AuthorLogin, p.AuthorID, p.AuthorType = "mallory", 4242, "User"
		}},
		{name: "api author is another bot", check: "author", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) {
			p.AuthorLogin, p.AuthorID = "evil[bot]", 4242
		}},
		{name: "bot id but user type", check: "author", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) { p.AuthorType = "User" }},
		{name: "role app author", check: "author", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) {
			p.AuthorLogin = "leniva-ab-pr-author[bot]"
		}},
		{name: "role app author, other case", check: "author", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) {
			p.AuthorLogin = "Leniva-AB-PR-Author[bot]"
		}},
		{name: "spoofed author, unsigned", check: "commits", setup: func(f *fx) {
			f.gh.SetPRCommits(repoName, 7, []core.PRCommit{
				{SHA: "a", AuthorID: botID, CommitterID: botID, Verified: true, VerificationReason: "valid"},
				{SHA: "b", AuthorID: botID, CommitterID: 4242, Verified: false, VerificationReason: "unsigned"}})
		}},
		{name: "unverified commit by the bot itself", check: "commits", setup: func(f *fx) {
			f.gh.SetPRCommits(repoName, 7, []core.PRCommit{{SHA: "a", AuthorID: botID, CommitterID: botID, Verified: false, VerificationReason: "unsigned"}})
		}},
		{name: "verified but reason not valid", check: "commits", setup: func(f *fx) {
			f.gh.SetPRCommits(repoName, 7, []core.PRCommit{{SHA: "a", AuthorID: botID, CommitterID: botID, Verified: true, VerificationReason: "unknown_key"}})
		}},
		{name: "verified commit committed by a writer", check: "commits", setup: func(f *fx) {
			f.gh.SetPRCommits(repoName, 7, []core.PRCommit{{SHA: "a", AuthorID: botID, CommitterID: 4242, Verified: true, VerificationReason: "valid"}})
		}},
		{name: "committer unknown", check: "commits", setup: func(f *fx) {
			f.gh.SetPRCommits(repoName, 7, []core.PRCommit{{SHA: "a", AuthorID: botID, Verified: true, VerificationReason: "valid"}})
		}},
		{name: "head moves after the files were read", check: "head", setup: func(f *fx) {
			f.afterFiles = func() {
				pr := core.PullRequest{Number: 7, NodeID: "PR_node_7", HeadSHA: strings.Repeat("2", 40), State: "open", HeadRef: "dependabot/go_modules/x",
					BaseRef: "main", AuthorLogin: "dependabot[bot]", AuthorID: botID, AuthorType: "Bot"}
				f.gh.AddPR(repoName, pr, []core.PRFile{{Filename: "go.mod", Status: "modified", Patch: goModBump}, {Filename: "go.sum", Status: "modified", Patch: goSumOK}}, []int64{botID, botID})
			}
		}},
		{name: "300 commits may be truncated", check: "api", pr: func(_ *core.PullRequest, _ *[]core.PRFile, a *[]int64) {
			*a = make([]int64, 300)
			for i := range *a {
				(*a)[i] = botID
			}
		}},
		{name: "lock file with foreign resolved host", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[0] = core.PRFile{Filename: "package.json", Status: "modified", Patch: npmOK}
			*f = append((*f)[:1], core.PRFile{Filename: "package-lock.json", Status: "modified",
				Patch: strings.ReplaceAll(lockOK, "registry.npmjs.org", "evil.example")})
		}},
		{name: "attacker package in a bumped lock entry", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[0] = core.PRFile{Filename: "package.json", Status: "modified", Patch: npmOK}
			*f = append((*f)[:1], core.PRFile{Filename: "package-lock.json", Status: "modified",
				Patch: strings.ReplaceAll(lockOK, "left-pad/-/left-pad-1.2.4", "attacker-pkg/-/attacker-pkg-1.2.4")})
		}},
		{name: "go.mod patch omitted by github", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[1].Patch = ""
		}},
		{name: "renamed lock file", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[1].Status = "renamed"
		}},
		{name: "override section bump", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			*f = []core.PRFile{{Filename: "package.json", Status: "modified", Patch: patch("   \"overrides\": {", "-    \"a\": \"1.0.0\"", "+    \"a\": \"1.0.1\"")}}
		}},
		{name: "a commit by someone else", check: "commits", pr: func(_ *core.PullRequest, _ *[]core.PRFile, a *[]int64) { *a = []int64{botID, 4242} }},
		{name: "a commit without author", check: "api", pr: func(_ *core.PullRequest, _ *[]core.PRFile, a *[]int64) { *a = []int64{botID, 0} }},
		{name: "no commits", check: "commits", pr: func(_ *core.PullRequest, _ *[]core.PRFile, a *[]int64) { *a = nil }},
		{name: "head moved", check: "head", o: opts{sha: "2222222222222222222222222222222222222222"}},
		{name: "pr closed", check: "state", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) { p.State = "closed" }},
		{name: "api says draft", check: "draft", pr: func(p *core.PullRequest, _ *[]core.PRFile, _ *[]int64) { p.Draft = true }},
		{name: "payload says draft", check: "draft", o: opts{draft: true}},
		{name: "major bump", check: "versions", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[0].Patch = strings.ReplaceAll(goModBump, "v1.2.4", "v2.0.0")
			(*f)[1].Patch = strings.ReplaceAll(goSumOK, "v1.2.4", "v2.0.0")
		}},
		{name: "0.y minor bump", check: "versions", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[0].Patch = strings.ReplaceAll(strings.ReplaceAll(goModBump, "v1.2.3", "v0.4.1"), "v1.2.4", "v0.5.0")
			(*f)[1].Patch = strings.ReplaceAll(strings.ReplaceAll(goSumOK, "v1.2.3", "v0.4.1"), "v1.2.4", "v0.5.0")
		}},
		{name: "one of two bumps is major", check: "versions", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			(*f)[0].Patch = goModBump + "@@ -20,2 +20,2 @@\n-\tgithub.com/q/r v1.0.0\n+\tgithub.com/q/r v2.0.0\n"
		}},
		{name: "non manifest file", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			*f = append(*f, core.PRFile{Filename: "main.go", Status: "modified", Patch: "+x"})
		}},
		{name: "workflow file", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			*f = append(*f, core.PRFile{Filename: ".github/workflows/ci.yml", Status: "modified", Patch: "+x"})
		}},
		{name: "only lock files", check: "files", pr: func(_ *core.PullRequest, f *[]core.PRFile, _ *[]int64) {
			*f = []core.PRFile{{Filename: "go.sum", Status: "modified", Patch: "+x"}}
		}},
		{name: "repo not in targets", check: "target", setup: func(f *fx) {
			f.bundle.Policies["deps-approve"].Rules[0].Targets.Repositories[0].ID = 3000002
		}},
		{name: "owner repositories target is not listed", check: "target", setup: func(f *fx) {
			f.bundle.Policies["deps-approve"].Rules[0].Targets = policy.Targets{Kind: policy.TargetOwnerRepos}
		}},
		{name: "action closed", check: "action", o: opts{action: "closed"}},
		{name: "action labeled", check: "action", o: opts{action: "labeled"}},
		{name: "event is not pull_request", check: "event", o: opts{event: "push"}},
		{name: "payload account is another owner", check: "owner", o: opts{owner: 777}},
		{name: "pr unknown to the api", check: "api", setup: func(f *fx) { f.gh.FailNext("/repos/leniva-ab/service-a/pulls/7", 500) }},
		{name: "files api failing", check: "api", setup: func(f *fx) { f.gh.FailNext("/repos/leniva-ab/service-a/pulls/7/files", 500) }},
		{name: "deps-approve registration lost", check: "mint", setup: func(f *fx) {
			f.cfg.DisabledRoles = []string{"deps-approve"}
		}},
		{name: "deps-merge disabled", check: "merge", setup: func(f *fx) {
			f.cfg.DisabledRoles = []string{"deps-merge"}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.addPR(c.pr)
			if c.setup != nil {
				c.setup(f)
			}
			if w := f.send(c.o); w.Code != 200 {
				t.Fatalf("status=%d, want 200", w.Code)
			}
			o, check := f.lastOutcome()
			if check != c.check {
				t.Fatalf("outcome=%q check=%q, want check %q", o, check, c.check)
			}
			rv, gq := f.writes()
			if c.check == "merge" {
				if gq != 0 {
					t.Fatalf("graphql=%d", gq)
				}
			} else if rv != 0 || gq != 0 {
				t.Fatalf("acted: reviews=%d graphql=%d", rv, gq)
			}
			if !f.allTokensRevoked() {
				t.Fatal("an internal token outlived the handler")
			}
		})
	}
}

func TestDepsNpmApproved(t *testing.T) {
	f := newFx(t)
	f.addPR(func(_ *core.PullRequest, files *[]core.PRFile, _ *[]int64) {
		*files = []core.PRFile{{Filename: "package.json", Status: "modified", Patch: npmOK},
			{Filename: "package-lock.json", Status: "modified", Patch: lockOK}}
	})
	f.send(opts{})
	if o, c := f.lastOutcome(); o != "approved" {
		t.Fatalf("outcome=%q check=%q", o, c)
	}
}

func TestDepsWebFlowCommitter(t *testing.T) {
	f := newFx(t)
	f.addPR(nil)
	f.gh.SetPRCommits(repoName, 7, []core.PRCommit{
		{SHA: "a", AuthorID: botID, CommitterID: botID, Verified: true, VerificationReason: "valid"},
		{SHA: "b", AuthorID: botID, CommitterID: 19864447, Verified: true, VerificationReason: "valid"}})
	f.send(opts{})
	if o, _ := f.lastOutcome(); o != "approved" {
		t.Fatalf("outcome=%q", o)
	}
}

func TestMintInternal(t *testing.T) {
	f := newFx(t)
	ctx := context.Background()
	read := core.Permissions{"pull_requests": "read", "contents": "read"}
	for _, c := range []struct {
		name  string
		role  string
		ids   []int64
		perms core.Permissions
	}{
		{"two repos", "deps-approve", []int64{repoID, 3000002}, read},
		{"no repos", "deps-approve", nil, read},
		{"no permissions", "deps-approve", []int64{repoID}, nil},
		{"permission beyond manifest", "deps-approve", []int64{repoID}, core.Permissions{"administration": "write"}},
		{"level beyond manifest", "deps-merge", []int64{repoID}, core.Permissions{"contents": "admin"}},
		{"repo outside installation", "deps-approve", []int64{12345}, read},
		{"unregistered role", "release", []int64{repoID}, read},
	} {
		if tok, err := f.svc.MintInternal(ctx, ownerID, c.role, c.ids, c.perms); err == nil {
			t.Errorf("%s: minted %q", c.name, tok.Value)
		}
	}
	// Only the adapter's own revoked metadata token may exist: no repository-scoped mint happened.
	if !f.allTokensRevoked() {
		t.Fatal("a token is live after denials")
	}
	if _, err := f.svc.MintInternal(ctx, 777, "deps-approve", []int64{repoID}, read); err == nil {
		t.Fatal("foreign owner minted")
	}
	tok, err := f.svc.MintInternal(ctx, ownerID, "deps-approve", []int64{repoID}, read)
	if err != nil || tok.Value == "" {
		t.Fatalf("err=%v", err)
	}
	f.au.FailWith(context.DeadlineExceeded)
	if _, err := f.svc.MintInternal(ctx, ownerID, "deps-approve", []int64{repoID}, read); err == nil {
		t.Fatal("minted with audit down")
	}
	toks := f.gh.IssuedTokens()
	if f.gh.TokenValid(toks[len(toks)-1]) {
		t.Fatal("token survived an audit failure")
	}
}
