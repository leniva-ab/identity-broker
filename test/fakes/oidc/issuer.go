// Package oidc is a fake GitHub Actions OIDC issuer for tests.
package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
)

// TB is the part of testing.TB the issuer uses, so the compose fakes binary can run it without a test.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
	Cleanup(func())
}

type key struct {
	kid  string
	priv *rsa.PrivateKey
}

// Issuer signs tokens with a run-time generated key and serves its JWKS.
type Issuer struct {
	URL     string
	JWKSURL string

	t    TB
	fail atomic.Bool
	srv  *httptest.Server
	hits atomic.Int64

	mu   sync.Mutex
	keys []key
	cur  int
	seq  int
}

// NewIssuer starts the issuer; the server stops with t.Cleanup.
func NewIssuer(t TB) *Issuer {
	t.Helper()
	i := NewStandalone(t, "")
	i.srv = httptest.NewServer(i.Handler())
	t.Cleanup(i.srv.Close)
	i.URL = i.srv.URL
	i.JWKSURL = i.srv.URL + "/.well-known/jwks"
	return i
}

// NewStandalone makes an issuer that serves nothing itself: the caller mounts Handler and
// says under which URL it is reachable.
func NewStandalone(t TB, url string) *Issuer {
	i := &Issuer{t: t, URL: url, JWKSURL: url + "/.well-known/jwks"}
	i.addKey()
	return i
}

// Handler serves the JWKS.
func (i *Issuer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks", i.serveJWKS)
	return mux
}

func (i *Issuer) addKey() {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		i.t.Fatalf("generate key: %v", err)
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	i.seq++
	var salt [6]byte
	_, _ = rand.Read(salt[:])
	i.keys = append(i.keys, key{kid: fmt.Sprintf("k%d-%x", i.seq, salt), priv: priv})
	i.cur = len(i.keys) - 1
}

// Rotate makes a new key current. Earlier keys stay published.
func (i *Issuer) Rotate() { i.addKey() }

// DropOld stops publishing every key except the current one.
func (i *Issuer) DropOld() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.keys, i.cur = []key{i.keys[i.cur]}, 0
}

// FailJWKS makes the JWKS endpoint answer 500 while on is true.
func (i *Issuer) FailJWKS(on bool) { i.fail.Store(on) }

// Kid returns the current key id.
func (i *Issuer) Kid() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.keys[i.cur].kid
}

// JWKSHits counts JWKS requests served.
func (i *Issuer) JWKSHits() int { return int(i.hits.Load()) }

// Sign returns an RS256 token over claims with the current key.
func (i *Issuer) Sign(claims map[string]any) string {
	return i.SignWithHeader(map[string]any{"alg": "RS256", "typ": "JWT", "kid": i.Kid()}, claims)
}

// SignWithHeader signs claims with the current key under a caller-chosen header.
func (i *Issuer) SignWithHeader(header, claims map[string]any) string {
	i.t.Helper()
	input := Segment(header) + "." + Segment(claims)
	i.mu.Lock()
	priv := i.keys[i.cur].priv
	i.mu.Unlock()
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		i.t.Fatalf("sign: %v", err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Segment encodes v as one base64url JSON JWT segment.
func Segment(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func (i *Issuer) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	i.hits.Add(1)
	if i.fail.Load() {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	type jwk struct {
		Kty string `json:"kty"`
		Use string `json:"use"`
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		N   string `json:"n"`
		E   string `json:"e"`
	}
	i.mu.Lock()
	var set struct {
		Keys []jwk `json:"keys"`
	}
	for _, k := range i.keys {
		set.Keys = append(set.Keys, jwk{
			Kty: "RSA", Use: "sig", Alg: "RS256", Kid: k.kid,
			N: base64.RawURLEncoding.EncodeToString(k.priv.N.Bytes()),
			E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.priv.E)).Bytes()),
		})
	}
	i.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(set)
}
