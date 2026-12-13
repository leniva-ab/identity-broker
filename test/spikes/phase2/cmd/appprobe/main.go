// Command appprobe makes one throwaway GitHub App through the manifest flow and runs a probe
// against it (SP-5: can an App delete itself with DELETE /app). The App is not a broker role.
// The private key GitHub returns stays in memory: nothing is written to disk, and the key is
// never printed. Test tooling for the Phase 2 spikes only.
package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"sync"
	"syscall"
	"time"
)

type config struct {
	api, web, listen, name, probe, org string
	out                                io.Writer
}

func main() {
	var c config
	flag.StringVar(&c.api, "api", "https://api.github.com", "GitHub API base URL")
	flag.StringVar(&c.web, "web", "https://github.com", "GitHub web base URL")
	flag.StringVar(&c.listen, "listen", "127.0.0.1:8090", "address of the manifest page")
	flag.StringVar(&c.name, "name", "ibroker-sp5-probe-"+time.Now().UTC().Format("20060102"), "App name (unique across GitHub)")
	flag.StringVar(&c.probe, "probe", "", "probe to run: delete-app")
	flag.StringVar(&c.org, "org", "", "create the App under this organization (default: the signed-in user)")
	flag.Parse()
	c.out = os.Stdout
	if err := serve(c); err != nil {
		fmt.Fprintln(os.Stderr, "appprobe:", err)
		os.Exit(1)
	}
}

func serve(c config) error {
	if c.probe != "delete-app" {
		return errors.New(`-probe must be "delete-app"`)
	}
	ln, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	p := newProbe(c)
	p.redirect = "http://" + ln.Addr().String() + "/callback"
	srv := &http.Server{Handler: p.handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	fmt.Fprintf(c.out, "open http://%s/ in the browser and create the App\n", ln.Addr())

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	select {
	case <-p.done:
	case <-ctx.Done():
	case <-time.After(15 * time.Minute):
		fmt.Fprintln(c.out, "appprobe: no callback within 15 minutes")
		p.err = errors.New("timed out waiting for the owner")
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shut)
	if p.err != nil {
		return p.err
	}
	return ctx.Err()
}

type probe struct {
	c        config
	state    string
	redirect string
	done     chan struct{}
	once     sync.Once
	err      error
}

func newProbe(c config) *probe {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return &probe{c: c, state: hex.EncodeToString(b), done: make(chan struct{})}
}

func (p *probe) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.page)
	mux.HandleFunc("GET /callback", p.callback)
	return mux
}

var pageTmpl = template.Must(template.New("p").Parse(
	`<!doctype html><title>appprobe</title><form method="post" action="{{.Action}}">` +
		`<input type="hidden" name="manifest" value="{{.Manifest}}"><button type="submit">Continue to GitHub</button></form>`))

func (p *probe) page(w http.ResponseWriter, _ *http.Request) {
	manifest, _ := json.Marshal(map[string]any{
		"name": p.c.name, "url": "http://127.0.0.1", "redirect_url": p.redirect, "public": false,
		"default_permissions": map[string]string{"metadata": "read"},
	})
	path := "/settings/apps/new"
	if p.c.org != "" {
		path = "/organizations/" + url.PathEscape(p.c.org) + path
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = pageTmpl.Execute(w, struct{ Action, Manifest string }{p.c.web + path + "?state=" + p.state, string(manifest)})
}

func (p *probe) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("state") != p.state || q.Get("code") == "" {
		http.Error(w, "bad state or code", http.StatusBadRequest)
		return
	}
	first := false
	p.once.Do(func() {
		first = true
		p.err = p.run(r.Context(), q.Get("code"))
		close(p.done)
	})
	if !first {
		http.Error(w, "already used", http.StatusConflict)
		return
	}
	if p.err != nil {
		fmt.Fprintln(p.c.out, "FAIL:", p.err)
		http.Error(w, "probe failed, see the terminal", http.StatusInternalServerError)
		return
	}
	_, _ = io.WriteString(w, "probe finished, see the terminal\n")
}

func (p *probe) run(ctx context.Context, code string) error {
	var conv struct {
		ID   int64  `json:"id"`
		Slug string `json:"slug"`
		PEM  string `json:"pem"`
	}
	if err := p.call(ctx, http.MethodPost, "/app-manifests/"+url.PathEscape(code)+"/conversions", "", &conv, http.StatusCreated); err != nil {
		return err
	}
	pemBytes := []byte(conv.PEM)
	conv.PEM = ""
	defer clear(pemBytes)
	key, err := parseKey(pemBytes)
	if err != nil {
		return err
	}
	fmt.Fprintf(p.c.out, "App %d (%s) created\n", conv.ID, conv.Slug)
	jwt, err := appJWT(key, conv.ID, time.Now())
	if err != nil {
		return err
	}
	// Positive control: GET /app with the JWT must work before the delete, so a 401 or 404 after it
	// means the App is gone, not that the JWT or the request was wrong. (An anonymous GET
	// /apps/<slug> is 404 for any private App, so it proves nothing.)
	status, err := p.status(ctx, http.MethodGet, "/app", jwt)
	fmt.Fprintf(p.c.out, "GET /app before delete: %d\n", status)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("GET /app answered %d before the delete, want 200", status)
	}
	status, err = p.status(ctx, http.MethodDelete, "/app", jwt)
	fmt.Fprintf(p.c.out, "DELETE /app: %d\n", status)
	if err != nil {
		return err
	}
	if status != http.StatusNoContent {
		return fmt.Errorf("DELETE /app answered %d, want 204", status)
	}
	status, err = p.status(ctx, http.MethodGet, "/app", jwt)
	fmt.Fprintf(p.c.out, "GET /app after delete: %d\n", status)
	if err != nil {
		return err
	}
	if status != http.StatusUnauthorized && status != http.StatusNotFound {
		return fmt.Errorf("GET /app answered %d after the delete, want 401 or 404", status)
	}
	fmt.Fprintln(p.c.out, "PASS: an App deletes itself with its own JWT")
	return nil
}

// call sends a request and decodes a JSON answer of the wanted status into out.
func (p *probe) call(ctx context.Context, method, path, bearer string, out any, want int) error {
	req, err := http.NewRequestWithContext(ctx, method, p.c.api+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != want {
		return fmt.Errorf("%s %s answered %d, want %d", method, path, resp.StatusCode, want)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

func (p *probe) status(ctx context.Context, method, path, bearer string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, p.c.api+path, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	return resp.StatusCode, nil
}

func parseKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(pemBytes)
	if blk == nil {
		return nil, errors.New("conversion returned no PEM block")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, errors.New("conversion key is neither PKCS#1 nor PKCS#8")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("conversion key is not RSA")
	}
	return rk, nil
}

func appJWT(key *rsa.PrivateKey, appID int64, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	claims, _ := json.Marshal(map[string]any{
		"iss": strconv.FormatInt(appID, 10), "iat": now.Add(-time.Minute).Unix(), "exp": now.Add(9 * time.Minute).Unix(),
	})
	signing := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + enc.EncodeToString(sig), nil
}
