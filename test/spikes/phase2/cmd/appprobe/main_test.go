package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// files lists every file under dirs. The test uses it on the working directory, $HOME and
// $TMPDIR, the places a careless probe would drop a key.
func files(t *testing.T, dirs ...string) []string {
	t.Helper()
	var out []string
	for _, d := range dirs {
		err := filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !e.IsDir() {
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func verifyJWT(t *testing.T, jwt string, pub *rsa.PublicKey, appID string) bool {
	t.Helper()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		return false
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Iss string `json:"iss"`
		Exp int64  `json:"exp"`
		Iat int64  `json:"iat"`
	}
	return json.Unmarshal(raw, &c) == nil && c.Iss == appID && c.Exp > c.Iat && c.Exp-c.Iat <= 600
}

func TestProbeNeverWritesPEM(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))

	fake := newFakeGitHub(t, key, pemText, true)
	defer fake.srv.Close()
	gh := fake.srv

	cwd, home, tmp := t.TempDir(), t.TempDir(), t.TempDir()
	t.Chdir(cwd)
	t.Setenv("HOME", home)
	t.Setenv("TMPDIR", tmp)
	t.Setenv("XDG_CACHE_HOME", home)

	// Positive control: the watcher must see a file in each directory, or an empty result proves nothing.
	for _, d := range []string{cwd, home, tmp} {
		c := filepath.Join(d, "canary")
		if err := os.WriteFile(c, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := files(t, d); len(got) != 1 {
			t.Fatalf("watcher blind in %s: %v", d, got)
		}
		if err := os.Remove(c); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	p := newProbe(config{api: gh.URL, web: "https://github.example", listen: "127.0.0.1:0", name: "ibroker-sp5-probe", probe: "delete-app", out: &out})
	srv := httptest.NewServer(p.handler())
	defer srv.Close()
	p.redirect = srv.URL + "/callback"

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	page, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(page.Body)
	page.Body.Close()
	if !bytes.Contains(body, []byte("github.example/settings/apps/new?state=")) {
		t.Fatalf("manifest page does not post to GitHub: %s", body)
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/callback?code=the-code&state="+p.state, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status %d: %s", resp.StatusCode, out.String())
	}
	select {
	case <-p.done:
	case <-ctx.Done():
		t.Fatal("probe never finished")
	}

	if !fake.deletedWithValidJWT() {
		t.Fatalf("the PEM was not used to delete the App: %s", out.String())
	}
	if !strings.Contains(out.String(), "GET /app before delete: 200") || !strings.Contains(out.String(), "DELETE /app: 204") ||
		!strings.Contains(out.String(), "GET /app after delete: 401") {
		t.Fatalf("results missing: %s", out.String())
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("output leaks the key")
	}
	if got := files(t, cwd, home, tmp); len(got) != 0 {
		t.Fatalf("probe wrote files: %v", got)
	}
}

// A DELETE that answers 204 but leaves the App alive must fail the probe: the 204 alone proves nothing.
func TestProbeFailsWhenAppSurvivesDelete(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	fake := newFakeGitHub(t, key, pemText, false)
	defer fake.srv.Close()
	var out bytes.Buffer
	p := newProbe(config{api: fake.srv.URL, web: "https://github.example", name: "ibroker-sp5-probe", probe: "delete-app", out: &out})
	srv := httptest.NewServer(p.handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/callback?code=the-code&state=" + p.state)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError || p.err == nil || !strings.Contains(p.err.Error(), "after the delete") {
		t.Fatalf("status %d err %v out %s", resp.StatusCode, p.err, out.String())
	}
	// A second callback with the same state must not run the probe again.
	resp, err = http.Get(srv.URL + "/callback?code=the-code&state=" + p.state)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("replay status %d", resp.StatusCode)
	}
}

type fakeGitHub struct {
	srv *httptest.Server
	mu  sync.Mutex
	// deleted: the App is gone; deletedOK: the DELETE came with a JWT that verifies.
	deleted, deletedOK bool
}

func (f *fakeGitHub) deletedWithValidJWT() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.deleted && f.deletedOK
}

// newFakeGitHub serves the conversion, GET /app and DELETE /app. GET /app needs a valid App JWT
// (401 without, and 401 once the App is deleted, as GitHub answers). With honest false the DELETE
// answers 204 and does nothing.
func newFakeGitHub(t *testing.T, key *rsa.PrivateKey, pemText string, honest bool) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		jwt, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		valid := verifyJWT(t, jwt, &key.PublicKey, "4242")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app-manifests/the-code/conversions":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 4242, "slug": "ibroker-sp5-probe", "pem": pemText,
				"client_secret": "x", "webhook_secret": "y"})
		case r.Method == http.MethodGet && r.URL.Path == "/app":
			if !valid || f.deleted {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"id":4242}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/app":
			if !valid || f.deleted {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			f.deletedOK = true
			f.deleted = honest
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	return f
}

func TestStateMismatchRejected(t *testing.T) {
	p := newProbe(config{api: "http://127.0.0.1:1", web: "https://github.example", name: "n", probe: "delete-app", out: io.Discard})
	srv := httptest.NewServer(p.handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/callback?code=c&state=wrong")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}
