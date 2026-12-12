package github_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/core"
	custody "github.com/leniva-ab/identity-broker/internal/custody/fake"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
)

const appID = 42

func appJWT(t *testing.T, s *fakegh.Server, now time.Time) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	kc := custody.New()
	kc.Create("k")
	if err := kc.Import(context.Background(), "k", der); err != nil {
		t.Fatal(err)
	}
	s.TrustAppKey(appID, &priv.PublicKey)
	jwt, err := core.BuildAppJWT(context.Background(), kc, "k", appID, now)
	if err != nil {
		t.Fatal(err)
	}
	return jwt
}

func call(t *testing.T, method, url, bearer, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestJWTVerification(t *testing.T) {
	s := fakegh.New(t)
	good := appJWT(t, s, time.Now())
	if c, _ := call(t, "GET", s.URL+"/app/installations", good, ""); c != 200 {
		t.Fatalf("good jwt: %d", c)
	}
	for name, tok := range map[string]string{
		"empty":   "",
		"garbage": "a.b.c",
		"badsig":  good[:len(good)-4] + "AAAA",
		"expired": appJWT(t, s, time.Now().Add(-time.Hour)),
		"future":  appJWT(t, s, time.Now().Add(time.Hour)),
	} {
		if c, _ := call(t, "GET", s.URL+"/app/installations", tok, ""); c != 401 {
			t.Errorf("%s: status %d, want 401", name, c)
		}
	}
}

func TestTokenLifecycleAndRecording(t *testing.T) {
	s := fakegh.New(t)
	jwt := appJWT(t, s, time.Now())
	s.AddInstallation(7, 1)
	c, body := call(t, "POST", s.URL+"/app/installations/7/access_tokens", jwt,
		`{"repository_ids":[5],"permissions":{"contents":"read"}}`)
	if c != 201 {
		t.Fatalf("mint: %d", c)
	}
	var tok struct{ Token string }
	if err := json.Unmarshal([]byte(body), &tok); err != nil {
		t.Fatal(err)
	}
	ids, perms := s.LastMint()
	if len(ids) != 1 || ids[0] != 5 || perms["contents"] != "read" {
		t.Fatalf("LastMint = %v %v", ids, perms)
	}
	if !s.TokenValid(tok.Token) || len(s.IssuedTokens()) != 1 {
		t.Fatal("token not tracked")
	}
	if c, _ := call(t, "GET", s.URL+"/installation/repositories", "nope", ""); c != 401 {
		t.Fatalf("bad token: %d", c)
	}
	if c, _ := call(t, "GET", s.URL+"/installation/repositories", tok.Token, ""); c != 200 {
		t.Fatalf("good token: %d", c)
	}
	if c, _ := call(t, "DELETE", s.URL+"/installation/token", tok.Token, ""); c != 204 {
		t.Fatalf("revoke: %d", c)
	}
	if s.TokenValid(tok.Token) {
		t.Fatal("token still valid")
	}
	if c, _ := call(t, "GET", s.URL+"/installation/repositories", tok.Token, ""); c != 401 {
		t.Fatalf("revoked token: %d", c)
	}
	for _, r := range s.Requests() {
		if r.Method == "POST" && r.Body == nil {
			t.Fatal("body not recorded")
		}
	}
}

func TestUnknownRouteAndFailNext(t *testing.T) {
	s := fakegh.New(t)
	if c, _ := call(t, "GET", s.URL+"/nope", "", ""); c != 404 {
		t.Fatalf("unknown route: %d", c)
	}
	s.FailNext("/app/installations", 503)
	if c, _ := call(t, "GET", s.URL+"/app/installations", "", ""); c != 503 {
		t.Fatalf("injected: %d", c)
	}
	if c, _ := call(t, "GET", s.URL+"/app/installations", "", ""); c != 401 {
		t.Fatalf("failure not consumed: %d", c)
	}
}
