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

	var (
		mu      sync.Mutex
		deleted bool
		jwtOK   bool
	)
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/app-manifests/the-code/conversions":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 4242, "slug": "ibroker-sp5-probe", "pem": pemText,
				"client_secret": "x", "webhook_secret": "y"})
		case r.Method == http.MethodDelete && r.URL.Path == "/app":
			jwt, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			jwtOK = verifyJWT(t, jwt, &key.PublicKey, "4242")
			if !jwtOK {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			deleted = true
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/apps/ibroker-sp5-probe":
			if deleted {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = io.WriteString(w, `{"id":4242}`)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer gh.Close()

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

	mu.Lock()
	ok := deleted && jwtOK
	mu.Unlock()
	if !ok {
		t.Fatalf("the PEM was not used to delete the App (deleted=%v jwtOK=%v): %s", deleted, jwtOK, out.String())
	}
	if !strings.Contains(out.String(), "DELETE /app: 204") || !strings.Contains(out.String(), "GET /apps/ibroker-sp5-probe: 404") {
		t.Fatalf("results missing: %s", out.String())
	}
	if strings.Contains(out.String(), "PRIVATE KEY") {
		t.Fatal("output leaks the key")
	}
	if got := files(t, cwd, home, tmp); len(got) != 0 {
		t.Fatalf("probe wrote files: %v", got)
	}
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
