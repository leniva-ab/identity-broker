package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/leniva-ab/identity-broker/internal/core"
	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

// newControl returns the control API. Bodies decode straight into the core types the fakes take.
func newControl(iss *oidc.Issuer, gh *fakegh.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { reply(w, map[string]string{"status": "ok"}) })

	post(mux, "/control/oidc/sign", func(in struct {
		Claims map[string]any `json:"claims"`
	}) (any, error) {
		return map[string]string{"token": iss.Sign(in.Claims)}, nil
	})
	post(mux, "/control/github/trust-key", func(in struct {
		AppID        int64  `json:"app_id"`
		PublicKeyPEM string `json:"public_key_pem"`
	}) (any, error) {
		blk, _ := pem.Decode([]byte(in.PublicKeyPEM))
		if blk == nil {
			return nil, errors.New("public_key_pem: no PEM block")
		}
		pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		rk, ok := pub.(*rsa.PublicKey)
		if !ok {
			return nil, errors.New("public key is not RSA")
		}
		gh.TrustAppKey(in.AppID, rk)
		return nil, nil
	})
	post(mux, "/control/github/installations", func(in struct {
		AppID          int64 `json:"app_id"`
		InstallationID int64 `json:"installation_id"`
		OwnerID        int64 `json:"owner_id"`
	}) (any, error) {
		gh.AddInstallation(in.AppID, in.InstallationID, in.OwnerID)
		return nil, nil
	})
	post(mux, "/control/github/repos", func(in struct {
		InstallationID int64     `json:"installation_id"`
		Repo           core.Repo `json:"repo"`
	}) (any, error) {
		gh.AddRepo(in.InstallationID, in.Repo)
		return nil, nil
	})
	post(mux, "/control/github/empty", func(in struct {
		Repo  string `json:"repo"`
		Empty bool   `json:"empty"`
	}) (any, error) {
		gh.SetRepoEmpty(in.Repo, in.Empty)
		return nil, nil
	})
	post(mux, "/control/github/conversions", func(in struct {
		Code       string          `json:"code"`
		Conversion core.Conversion `json:"conversion"`
	}) (any, error) {
		gh.SetConversion(in.Code, in.Conversion)
		return nil, nil
	})
	post(mux, "/control/github/prs", func(in struct {
		Repo            string           `json:"repo"`
		PR              core.PullRequest `json:"pr"`
		Files           []core.PRFile    `json:"files"`
		CommitAuthorIDs []int64          `json:"commit_author_ids"`
	}) (any, error) {
		gh.AddPR(in.Repo, in.PR, in.Files, in.CommitAuthorIDs)
		return nil, nil
	})
	mux.HandleFunc("GET /control/github/requests", func(w http.ResponseWriter, _ *http.Request) { reply(w, gh.Requests()) })
	mux.HandleFunc("GET /control/github/tokens", func(w http.ResponseWriter, _ *http.Request) {
		live := 0
		all := gh.IssuedTokens()
		for _, t := range all {
			if gh.TokenValid(t) {
				live++
			}
		}
		reply(w, map[string]int{"issued": len(all), "live": live})
	})
	return mux
}

// post registers a JSON POST handler; a panic from a fake (its fatal path) becomes a 500.
func post[T any](mux *http.ServeMux, path string, f func(T) (any, error)) {
	mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
		var in T
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err == nil {
			err = json.Unmarshal(raw, &in)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var out any
		func() {
			defer func() {
				if p := recover(); p != nil {
					err = fmt.Errorf("fake failed: %v", p)
				}
			}()
			out, err = f(in)
		}()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if out == nil {
			out = map[string]string{"status": "ok"}
		}
		reply(w, out)
	})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
