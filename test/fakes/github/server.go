// Package github is an in-memory fake of the GitHub REST and GraphQL endpoints
// the broker's SCM adapter uses. Unknown routes answer 404.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
)

// TB is the part of testing.TB the fake uses, so the compose fakes binary can run it without a test.
type TB interface {
	Cleanup(func())
}

// Request is one recorded request. Auth header values are never kept.
type Request struct {
	Method, Path string
	Body         any
}

type installation struct {
	appID, id, ownerID int64
	// enterprise is the slug of an enterprise account; ownerID is 0 then.
	enterprise string
}

// EnterpriseCall is one install or add-repositories call the fake accepted.
type EnterpriseCall struct {
	Method, Enterprise, Org string
	InstallationID          int64
	ClientID, Selection     string
	Repositories            []string
}

type issued struct {
	live           bool
	expires        time.Time
	installationID int64
	repoIDs        []int64 // nil = every repository of the installation
	perms          core.Permissions
}

type appCtxKey struct{}

// maxFiles mirrors GitHub, which truncates the pull request files list.
const maxFiles = 3000

type pullRequest struct {
	pr      core.PullRequest
	files   []core.PRFile
	commits []core.PRCommit
}

// maxCommits mirrors GitHub, which silently truncates the pull request commits list.
const maxCommits = 250

// Server is the fake. Create it with New.
type Server struct {
	URL string

	srv *httptest.Server

	mu         sync.Mutex
	keys       map[int64]*rsa.PublicKey
	installs   []installation
	repos      map[int64][]core.Repo
	empty      map[string]bool
	prs        map[string]*pullRequest
	rules      map[string][]string
	checks     map[string][]core.CheckRun
	convs      map[string]core.Conversion
	apps       map[int64]core.AppInfo
	rulesets   map[string][]core.BypassActor
	deploys    map[string]core.Deployment
	branches   map[string]string
	runs       map[string]int64
	tokens     map[string]*issued
	order      []string
	failNext   map[string]int
	rateNext   map[string]bool
	reqs       []Request
	lastIDs    []int64
	lastPerms  core.Permissions
	tokenTTL   time.Duration
	nextTokSeq int
	entCalls   []EnterpriseCall
	accessible map[string][]core.Repo
	nextInstID int64
}

// New starts a fake GitHub that is closed with the test.
func New(t TB) *Server {
	s := NewStandalone("")
	s.srv = httptest.NewServer(s.Handler())
	s.URL = s.srv.URL
	t.Cleanup(s.srv.Close)
	return s
}

// NewStandalone makes a fake that serves nothing itself: the caller mounts Handler and gives
// the URL clients reach it under, which the pagination links use.
func NewStandalone(url string) *Server {
	return &Server{
		URL: url, keys: map[int64]*rsa.PublicKey{}, repos: map[int64][]core.Repo{},
		empty: map[string]bool{}, prs: map[string]*pullRequest{}, rules: map[string][]string{},
		checks: map[string][]core.CheckRun{}, convs: map[string]core.Conversion{}, apps: map[int64]core.AppInfo{},
		rulesets: map[string][]core.BypassActor{}, deploys: map[string]core.Deployment{}, branches: map[string]string{}, runs: map[string]int64{}, tokens: map[string]*issued{},
		failNext: map[string]int{}, rateNext: map[string]bool{}, tokenTTL: time.Hour,
	}
}

// Handler serves the fake GitHub API.
func (s *Server) Handler() http.Handler { return http.HandlerFunc(s.serve) }

// TrustAppKey registers the public key that App appID's JWTs must verify against.
func (s *Server) TrustAppKey(appID int64, pub *rsa.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[appID] = pub
}

// AddInstallation registers an installation of App appID on account ownerID.
func (s *Server) AddInstallation(appID, installationID, ownerID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.installs = append(s.installs, installation{appID: appID, id: installationID, ownerID: ownerID})
}

// AddEnterpriseInstallation registers an installation of App appID on the enterprise account slug.
func (s *Server) AddEnterpriseInstallation(appID, installationID int64, slug string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.installs = append(s.installs, installation{appID: appID, id: installationID, enterprise: slug})
}

// SetAccessibleRepos sets what the enterprise's accessible_repositories listing of org returns.
func (s *Server) SetAccessibleRepos(enterprise, org string, repos []core.Repo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.accessible == nil {
		s.accessible = map[string][]core.Repo{}
	}
	s.accessible[enterprise+"/"+org] = repos
}

// EnterpriseCalls returns the install and add-repositories calls so far, in order.
func (s *Server) EnterpriseCalls() []EnterpriseCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]EnterpriseCall(nil), s.entCalls...)
}

// AddRepo makes r visible to the installation.
func (s *Server) AddRepo(installationID int64, r core.Repo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.repos[installationID] = append(s.repos[installationID], r)
}

// SetRepoEmpty makes the commits API answer 409 for the repository.
func (s *Server) SetRepoEmpty(repoFullName string, empty bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.empty[repoFullName] = empty
}

// AddPR stores a pull request with its files and commit author IDs (0 = null author). Each
// commit is verified, with the author as committer; SetPRCommits replaces them.
func (s *Server) AddPR(repoFullName string, pr core.PullRequest, files []core.PRFile, commitAuthorIDs []int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	commits := make([]core.PRCommit, len(commitAuthorIDs))
	for i, id := range commitAuthorIDs {
		commits[i] = core.PRCommit{SHA: "c" + strconv.Itoa(i) + "-" + strconv.FormatInt(id, 10), AuthorID: id, CommitterID: id,
			Verified: true, VerificationReason: "valid"}
	}
	s.prs[prKey(repoFullName, pr.Number)] = &pullRequest{pr, files, commits}
}

// SetPRCommits replaces the commits of a stored pull request (author or committer 0 = null).
func (s *Server) SetPRCommits(repoFullName string, number int, commits []core.PRCommit) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prs[prKey(repoFullName, number)].commits = commits
}

// SetRules sets the rule types that apply to a branch.
func (s *Server) SetRules(repoFullName, branch string, ruleTypes []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rules[repoFullName+"#"+branch] = ruleTypes
}

func (s *Server) SetCheckRuns(repoFullName, sha string, runs []core.CheckRun) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checks[repoFullName+"@"+sha] = runs
}

func (s *Server) SetConversion(code string, c core.Conversion) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.convs[code] = c
}

// SetApp makes GET /app answer info for a JWT of App appID; without it only the ID is answered.
func (s *Server) SetApp(appID int64, info core.AppInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[appID] = info
}

// SetBranch sets the head commit the branches API serves; the SHA is served as given.
func (s *Server) SetBranch(repoFullName, branch, sha string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.branches[repoFullName+"#"+branch] = sha
}

// SetRun sets the check suite of a workflow run.
func (s *Server) SetRun(repoFullName string, runID, checkSuiteID int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs[repoFullName+"#"+strconv.FormatInt(runID, 10)] = checkSuiteID
}

// SetDeployment stores a deployment of a repository; the SHA is served as given.
func (s *Server) SetDeployment(repoFullName string, d core.Deployment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deploys[repoFullName+"#"+strconv.FormatInt(d.ID, 10)] = d
}

// SetRuleset stores bypass actors. scope is an org login or a repo full name.
func (s *Server) SetRuleset(scope string, id int64, actors []core.BypassActor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rulesets[scope+"#"+strconv.FormatInt(id, 10)] = actors
}

// SetTokenTTL changes the lifetime of tokens minted from now on.
func (s *Server) SetTokenTTL(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenTTL = d
}

// FailNext answers the next request to path with status, before auth.
func (s *Server) FailNext(path string, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failNext[path] = status
}

// RateLimitNext answers the next request to path with 403 and X-RateLimit-Remaining: 0.
func (s *Server) RateLimitNext(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rateNext[path] = true
}

func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// IssuedTokens lists every token ever minted, oldest first.
func (s *Server) IssuedTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.order...)
}

// TokenValid reports whether tok is issued, not revoked and not expired.
func (s *Server) TokenValid(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.validLocked(tok)
}

// LastMint returns the repository IDs (nil when omitted) and permissions of the latest mint.
func (s *Server) LastMint() ([]int64, core.Permissions) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int64(nil), s.lastIDs...), s.lastPerms
}

func prKey(repo string, n int) string { return repo + "#" + strconv.Itoa(n) }

func (s *Server) validLocked(tok string) bool {
	i, ok := s.tokens[tok]
	return ok && i.live && time.Now().Before(i.expires)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var body any
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{r.Method, r.URL.Path, body})
	status, failing := s.failNext[r.URL.Path]
	delete(s.failNext, r.URL.Path)
	rate := s.rateNext[r.URL.Path]
	delete(s.rateNext, r.URL.Path)
	s.mu.Unlock()
	if rate {
		w.Header().Set("X-RateLimit-Remaining", "0")
		http.Error(w, "rate limited", http.StatusForbidden)
		return
	}
	if failing {
		http.Error(w, "injected", status)
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /app/installations", s.appAuth(s.listInstallations))
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", s.appAuth(func(w http.ResponseWriter, r *http.Request) {
		s.mint(w, r, raw)
	}))
	mux.HandleFunc("DELETE /installation/token", s.revoke)
	mux.HandleFunc("GET /enterprises/{enterprise}/apps/installable_organizations/{org}/accessible_repositories", s.instAuth(s.accessibleRepos))
	mux.HandleFunc("POST /enterprises/{enterprise}/apps/organizations/{org}/installations", s.instAuth(s.enterpriseInstall))
	mux.HandleFunc("PATCH /enterprises/{enterprise}/apps/organizations/{org}/installations/{id}/repositories/add", s.instAuth(s.enterpriseAdd))
	mux.HandleFunc("GET /installation/repositories", s.instAuth(s.instRepos))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/{n}", s.instAuth(s.getPR))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/{n}/files", s.instAuth(s.prFiles))
	mux.HandleFunc("GET /repos/{owner}/{repo}/pulls/{n}/commits", s.instAuth(s.prCommits))
	mux.HandleFunc("POST /repos/{owner}/{repo}/pulls/{n}/reviews", s.instAuth(s.review))
	mux.HandleFunc("POST /graphql", s.instAuth(func(w http.ResponseWriter, r *http.Request) { s.graphql(w, raw) }))
	mux.HandleFunc("GET /repos/{owner}/{repo}/rules/branches/{branch...}", s.instAuth(s.branchRules))
	mux.HandleFunc("GET /repos/{owner}/{repo}/commits/{sha}/check-runs", s.instAuth(s.checkRuns))
	mux.HandleFunc("GET /repos/{owner}/{repo}/commits", s.instAuth(s.commits))
	mux.HandleFunc("POST /repos/{owner}/{repo}/actions/runs/{run}/deployment_protection_rule", s.instAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("GET /repos/{owner}/{repo}/branches/{branch...}", s.instAuth(s.branch))
	mux.HandleFunc("GET /repos/{owner}/{repo}/actions/runs/{run}", s.instAuth(s.run))
	mux.HandleFunc("GET /repos/{owner}/{repo}/deployments/{id}", s.instAuth(s.deployment))
	mux.HandleFunc("GET /orgs/{org}/rulesets/{id}", s.instAuth(s.orgRuleset))
	mux.HandleFunc("GET /repos/{owner}/{repo}/rulesets/{id}", s.instAuth(s.repoRuleset))
	mux.HandleFunc("POST /app-manifests/{code}/conversions", s.convert)
	mux.HandleFunc("GET /app", s.appAuth(s.currentApp))
	mux.ServeHTTP(w, r)
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if v, ok := strings.CutPrefix(h, "Bearer "); ok {
		return v
	}
	return ""
}

func (s *Server) appAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		appID, ok := s.verifyJWT(bearer(r))
		if !ok {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), appCtxKey{}, appID)))
	}
}

func (s *Server) instAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.TokenValid(bearer(r)) {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) verifyJWT(tok string) (int64, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return 0, false
	}
	enc := base64.RawURLEncoding
	hdr, err1 := enc.DecodeString(parts[0])
	pl, err2 := enc.DecodeString(parts[1])
	sig, err3 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, false
	}
	var h struct{ Alg string }
	var c struct {
		Iss      string
		Iat, Exp int64
	}
	if json.Unmarshal(hdr, &h) != nil || json.Unmarshal(pl, &c) != nil || h.Alg != "RS256" {
		return 0, false
	}
	appID, err := strconv.ParseInt(c.Iss, 10, 64)
	if err != nil {
		return 0, false
	}
	s.mu.Lock()
	pub := s.keys[appID]
	s.mu.Unlock()
	if pub == nil {
		return 0, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
		return 0, false
	}
	now := time.Now().Unix()
	if c.Iat <= 0 || c.Exp <= c.Iat || c.Exp-c.Iat > 600 {
		return 0, false
	}
	return appID, c.Iat <= now && now <= c.Exp
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// page returns the [lo,hi) window for the request and sets the Link header.
func (s *Server) page(w http.ResponseWriter, r *http.Request, n int) (lo, hi int) {
	per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
	if per <= 0 {
		per = 30
	}
	per = min(per, 100)
	pg, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pg = max(pg, 1)
	lo = min((pg-1)*per, n)
	hi = min(lo+per, n)
	if hi < n {
		q := r.URL.Query()
		q.Set("page", strconv.Itoa(pg+1))
		w.Header().Set("Link", fmt.Sprintf(`<%s%s?%s>; rel="next"`, s.URL, r.URL.Path, q.Encode()))
	}
	return lo, hi
}

func (s *Server) listInstallations(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	appID, _ := r.Context().Value(appCtxKey{}).(int64)
	var all []installation
	for _, in := range s.installs {
		if in.appID == appID {
			all = append(all, in)
		}
	}
	s.mu.Unlock()
	lo, hi := s.page(w, r, len(all))
	out := []map[string]any{}
	for _, in := range all[lo:hi] {
		account := map[string]any{"id": in.ownerID}
		if in.enterprise != "" {
			account = map[string]any{"slug": in.enterprise, "name": in.enterprise}
		}
		out = append(out, map[string]any{"id": in.id, "account": account})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) mint(w http.ResponseWriter, r *http.Request, raw []byte) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		http.Error(w, "bad body", http.StatusUnprocessableEntity)
		return
	}
	s.mu.Lock()
	appID, _ := r.Context().Value(appCtxKey{}).(int64)
	known := false
	for _, in := range s.installs {
		known = known || (in.id == id && in.appID == appID)
	}
	if !known {
		s.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	for _, want := range req.RepositoryIDs {
		has := false
		for _, repo := range s.repos[id] {
			has = has || repo.ID == want
		}
		if !has {
			s.mu.Unlock()
			http.Error(w, "repository not accessible", http.StatusUnprocessableEntity)
			return
		}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s.nextTokSeq++
	tok := "fakeinst_" + hex.EncodeToString(b)
	exp := time.Now().Add(s.tokenTTL)
	s.tokens[tok] = &issued{live: true, expires: exp, installationID: id, repoIDs: req.RepositoryIDs, perms: req.Permissions}
	s.order = append(s.order, tok)
	s.lastIDs, s.lastPerms = req.RepositoryIDs, core.Permissions(req.Permissions)
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{
		"token": tok, "expires_at": exp.UTC().Format(time.RFC3339), "permissions": req.Permissions,
	})
}

// enterpriseAuth reports whether tok is a live token of an enterprise installation that holds
// the enterprise permission for write.
func (s *Server) enterpriseAuth(tok, perm string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.tokens[tok]
	if t == nil || t.perms[perm] != "write" {
		return false
	}
	for _, in := range s.installs {
		if in.id == t.installationID && in.enterprise != "" {
			return true
		}
	}
	return false
}

func (s *Server) accessibleRepos(w http.ResponseWriter, r *http.Request) {
	if !s.enterpriseAuth(bearer(r), "enterprise_organization_installations") {
		http.Error(w, "resource not accessible", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	all := s.accessible[r.PathValue("enterprise")+"/"+r.PathValue("org")]
	s.mu.Unlock()
	lo, hi := s.page(w, r, len(all))
	out := []map[string]any{}
	for _, repo := range all[lo:hi] {
		out = append(out, map[string]any{"id": repo.ID, "name": repo.Name})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) enterpriseInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ClientID     string   `json:"client_id"`
		Selection    string   `json:"repository_selection"`
		Repositories []string `json:"repositories"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ClientID == "" {
		http.Error(w, "bad body", http.StatusUnprocessableEntity)
		return
	}
	if !s.enterpriseAuth(bearer(r), "enterprise_organization_installations") {
		http.Error(w, "resource not accessible", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	s.nextInstID++
	id := 70000 + s.nextInstID
	s.entCalls = append(s.entCalls, EnterpriseCall{
		Method: r.Method, Enterprise: r.PathValue("enterprise"), Org: r.PathValue("org"), InstallationID: id,
		ClientID: req.ClientID, Selection: req.Selection, Repositories: req.Repositories,
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id})
}

func (s *Server) enterpriseAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Repositories []string `json:"repositories"`
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if jerr := json.NewDecoder(r.Body).Decode(&req); jerr != nil || err != nil {
		http.Error(w, "bad request", http.StatusUnprocessableEntity)
		return
	}
	if !s.enterpriseAuth(bearer(r), "enterprise_organization_installation_repositories") {
		http.Error(w, "resource not accessible", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	s.entCalls = append(s.entCalls, EnterpriseCall{
		Method: r.Method, Enterprise: r.PathValue("enterprise"), Org: r.PathValue("org"), InstallationID: id,
		Repositories: req.Repositories,
	})
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"id": id})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	s.mu.Lock()
	ok := s.validLocked(tok)
	if ok {
		s.tokens[tok].live = false
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) instRepos(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var all []core.Repo
	if t := s.tokens[bearer(r)]; t != nil {
		for _, repo := range s.repos[t.installationID] {
			if t.repoIDs == nil || slices.Contains(t.repoIDs, repo.ID) {
				all = append(all, repo)
			}
		}
	}
	s.mu.Unlock()
	lo, hi := s.page(w, r, len(all))
	out := []map[string]any{}
	for _, repo := range all[lo:hi] {
		out = append(out, map[string]any{
			"id": repo.ID, "name": repo.Name, "full_name": repo.FullName,
			"owner": map[string]any{"id": repo.OwnerID},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total_count": len(all), "repositories": out})
}

func (s *Server) lookupPR(w http.ResponseWriter, r *http.Request) *pullRequest {
	n, _ := strconv.Atoi(r.PathValue("n"))
	s.mu.Lock()
	pr := s.prs[prKey(r.PathValue("owner")+"/"+r.PathValue("repo"), n)]
	s.mu.Unlock()
	if pr == nil {
		http.NotFound(w, r)
	}
	return pr
}

func (s *Server) getPR(w http.ResponseWriter, r *http.Request) {
	p := s.lookupPR(w, r)
	if p == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"number": p.pr.Number, "node_id": p.pr.NodeID, "state": p.pr.State, "draft": p.pr.Draft,
		"head": map[string]any{"sha": p.pr.HeadSHA, "ref": p.pr.HeadRef},
		"base": map[string]any{"ref": p.pr.BaseRef},
		"user": map[string]any{"login": p.pr.AuthorLogin, "id": p.pr.AuthorID, "type": p.pr.AuthorType},
	})
}

func (s *Server) prFiles(w http.ResponseWriter, r *http.Request) {
	p := s.lookupPR(w, r)
	if p == nil {
		return
	}
	files := p.files[:min(len(p.files), maxFiles)]
	lo, hi := s.page(w, r, len(files))
	out := []map[string]any{}
	for _, f := range files[lo:hi] {
		out = append(out, map[string]any{"filename": f.Filename, "status": f.Status, "patch": f.Patch})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) prCommits(w http.ResponseWriter, r *http.Request) {
	p := s.lookupPR(w, r)
	if p == nil {
		return
	}
	commits := p.commits[:min(len(p.commits), maxCommits)]
	lo, hi := s.page(w, r, len(commits))
	out := []map[string]any{}
	for _, c := range commits[lo:hi] {
		m := map[string]any{"sha": c.SHA, "author": nil, "committer": nil,
			"commit": map[string]any{"verification": map[string]any{"verified": c.Verified, "reason": c.VerificationReason}}}
		if c.AuthorID != 0 {
			m["author"] = map[string]any{"id": c.AuthorID}
		}
		if c.CommitterID != 0 {
			m["committer"] = map[string]any{"id": c.CommitterID}
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	if s.lookupPR(w, r) == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": 1, "state": "APPROVED"})
}

func (s *Server) graphql(w http.ResponseWriter, raw []byte) {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	if json.Unmarshal(raw, &req) != nil || !strings.Contains(req.Query, "enablePullRequestAutoMerge") {
		writeJSON(w, http.StatusOK, map[string]any{"errors": []map[string]any{{"message": "unsupported"}}})
		return
	}
	id, _ := req.Variables["id"].(string)
	oid, _ := req.Variables["oid"].(string)
	s.mu.Lock()
	found := false
	for _, p := range s.prs {
		// GitHub refuses when the head moved since the caller looked.
		found = found || (p.pr.NodeID == id && p.pr.HeadSHA == oid)
	}
	s.mu.Unlock()
	if !found {
		writeJSON(w, http.StatusOK, map[string]any{"errors": []map[string]any{{"message": "not found"}}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"enablePullRequestAutoMerge": map[string]any{"clientMutationId": nil}}})
}

func (s *Server) branchRules(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	types, ok := s.rules[r.PathValue("owner")+"/"+r.PathValue("repo")+"#"+r.PathValue("branch")]
	s.mu.Unlock()
	if !ok {
		types = []string{}
	}
	lo, hi := s.page(w, r, len(types))
	out := []map[string]any{}
	for _, ty := range types[lo:hi] {
		out = append(out, map[string]any{"type": ty})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) checkRuns(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	runs := s.checks[r.PathValue("owner")+"/"+r.PathValue("repo")+"@"+r.PathValue("sha")]
	s.mu.Unlock()
	lo, hi := s.page(w, r, len(runs))
	out := []map[string]any{}
	for _, c := range runs[lo:hi] {
		var concl any
		if c.Conclusion != "" {
			concl = c.Conclusion
		}
		out = append(out, map[string]any{"name": c.Name, "status": c.Status, "conclusion": concl, "app": map[string]any{"id": c.AppID},
			"check_suite": map[string]any{"id": c.CheckSuiteID}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"total_count": len(runs), "check_runs": out})
}

func (s *Server) commits(w http.ResponseWriter, r *http.Request) {
	full := r.PathValue("owner") + "/" + r.PathValue("repo")
	s.mu.Lock()
	empty := s.empty[full]
	known := false
	for _, rs := range s.repos {
		for _, repo := range rs {
			known = known || repo.FullName == full
		}
	}
	_, flagged := s.empty[full]
	s.mu.Unlock()
	switch {
	case empty:
		writeJSON(w, http.StatusConflict, map[string]any{"message": "Git Repository is empty."})
	case known || flagged:
		writeJSON(w, http.StatusOK, []map[string]any{{"sha": "abc"}})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) branch(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	sha, ok := s.branches[r.PathValue("owner")+"/"+r.PathValue("repo")+"#"+r.PathValue("branch")]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"commit": map[string]any{"sha": sha}})
}

func (s *Server) run(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	id, ok := s.runs[r.PathValue("owner")+"/"+r.PathValue("repo")+"#"+r.PathValue("run")]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": r.PathValue("run"), "check_suite_id": id})
}

func (s *Server) deployment(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	d, ok := s.deploys[r.PathValue("owner")+"/"+r.PathValue("repo")+"#"+r.PathValue("id")]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": d.ID, "ref": d.Ref, "sha": d.SHA, "environment": d.Environment})
}

func (s *Server) ruleset(w http.ResponseWriter, scope, id string) {
	s.mu.Lock()
	actors, ok := s.rulesets[scope+"#"+id]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	out := []map[string]any{}
	for _, a := range actors {
		out = append(out, map[string]any{"actor_id": a.ActorID, "actor_type": a.ActorType})
	}
	writeJSON(w, http.StatusOK, map[string]any{"bypass_actors": out})
}

func (s *Server) orgRuleset(w http.ResponseWriter, r *http.Request) {
	s.ruleset(w, r.PathValue("org"), r.PathValue("id"))
}

func (s *Server) repoRuleset(w http.ResponseWriter, r *http.Request) {
	s.ruleset(w, r.PathValue("owner")+"/"+r.PathValue("repo"), r.PathValue("id"))
}

func (s *Server) convert(w http.ResponseWriter, r *http.Request) {
	code, _ := url.PathUnescape(r.PathValue("code"))
	s.mu.Lock()
	c, ok := s.convs[code]
	delete(s.convs, code) // codes are single-use
	if _, known := s.apps[c.AppID]; ok && !known {
		// The converted App exists on GitHub from now on, so GET /app describes it.
		s.apps[c.AppID] = core.AppInfo{
			ID: c.AppID, OwnerID: c.OwnerID, Slug: c.Slug, ClientID: c.ClientID, OwnerType: "Organization",
			OwnerLogin: c.OwnerLogin, Permissions: c.Permissions, Events: c.Events,
		}
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": c.AppID, "slug": c.Slug, "client_id": c.ClientID,
		"client_secret": string(c.ClientSecret), "webhook_secret": string(c.WebhookSecret), "pem": string(c.PEM),
		"owner":       map[string]any{"id": c.OwnerID, "login": c.OwnerLogin},
		"permissions": c.Permissions, "events": c.Events,
	})
}

func (s *Server) currentApp(w http.ResponseWriter, r *http.Request) {
	id, _ := r.Context().Value(appCtxKey{}).(int64)
	s.mu.Lock()
	a, ok := s.apps[id]
	s.mu.Unlock()
	if !ok {
		a = core.AppInfo{ID: id}
	}
	owner := map[string]any{"id": a.OwnerID, "login": a.OwnerLogin, "type": a.OwnerType}
	if a.OwnerType == "Enterprise" {
		owner = map[string]any{"id": a.OwnerID, "slug": a.OwnerSlug, "name": a.OwnerSlug}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": a.ID, "slug": a.Slug, "client_id": a.ClientID, "owner": owner,
		"permissions": a.Permissions, "events": a.Events,
	})
}
