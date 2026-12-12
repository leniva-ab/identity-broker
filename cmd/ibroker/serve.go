package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	auditmem "github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	custodyfake "github.com/leniva-ab/identity-broker/internal/custody/fake"
	"github.com/leniva-ab/identity-broker/internal/exchange"
	idgithub "github.com/leniva-ab/identity-broker/internal/identity/github"
	"github.com/leniva-ab/identity-broker/internal/onboarding"
	"github.com/leniva-ab/identity-broker/internal/policy"
	scmgithub "github.com/leniva-ab/identity-broker/internal/scm/github"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	"github.com/leniva-ab/identity-broker/internal/server"
	storemem "github.com/leniva-ab/identity-broker/internal/store/memory"
	"github.com/leniva-ab/identity-broker/internal/webhook"
)

func runServe(stderr io.Writer) int {
	fail := func(err error) int {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	path := os.Getenv("IBROKER_CONFIG")
	if path == "" {
		return fail(errors.New("IBROKER_CONFIG is required"))
	}
	h, err := buildHandler(path)
	if err != nil {
		return fail(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if os.Getenv("AWS_LAMBDA_RUNTIME_API") != "" {
		if err := server.ServeLambda(ctx, h); err != nil {
			return fail(err)
		}
		return 0
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		return fail(err)
	}
	if err := serveHTTP(ctx, ln, h); err != nil {
		return fail(err)
	}
	return 0
}

// buildHandler loads the config and every pinned bundle, and fails before anything listens.
func buildHandler(cfgPath string) (http.Handler, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	bundles := map[int64]*policy.Bundle{}
	var shas []string
	for _, o := range cfg.Owners {
		b, err := loadBundle(o)
		if err != nil {
			return nil, fmt.Errorf("owner %d: bundle: %w", o.OwnerID, err)
		}
		bundles[o.OwnerID] = b
		shas = append(shas, "sha256:"+b.SHA256)
	}
	if cfg.Cloud != "local" {
		return nil, fmt.Errorf("cloud %q: cloud adapter not built yet", cfg.Cloud)
	}
	verifier := idgithub.NewVerifier(idgithub.VerifierOptions{
		Issuer: cfg.OIDCIssuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL,
	})
	custody, st, au, scm := custodyfake.New(), storemem.NewStore(), auditmem.NewAudit(), scmgithub.New(cfg.GitHubAPI, nil)
	hs := server.Handlers{Version: version, BundleSHAs: shas}
	if cfg.Mode == "onboarding" {
		// The in-memory custody has no slots; a local run creates the empty slots it onboards into.
		for _, o := range cfg.Owners {
			for role := range bundles[o.OwnerID].Manifests {
				ref := config.KeyRef(o.OwnerID, role)
				custody.Create(ref)
				custody.Create(ref + "-next")
			}
		}
		hs.Onboarding = onboarding.New(onboarding.Deps{
			Verifier: verifier, Bundles: bundles, Config: cfg, Custody: custody, Store: st,
			Audit: au, SCM: scm, Secrets: secretsmem.NewSecrets(),
		})
	} else {
		svc := exchange.New(exchange.Deps{
			Verifier: verifier, Bundles: bundles, Config: cfg, Custody: custody, Store: st, Audit: au, SCM: scm,
		})
		hs.Exchange = svc
		hs.Webhooks = webhook.New(webhook.Deps{
			Bundles: bundles, Config: cfg, Store: st, Audit: au, Secrets: secretsmem.NewSecrets(), SCM: scm, Minter: svc,
		})
	}
	return server.New(cfg.Mode, hs), nil
}

func loadBundle(o config.OwnerConfig) (*policy.Bundle, error) {
	f, err := os.Open(o.BundlePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.LoadArchive(f, o.BundleSHA256)
}

// serveHTTP serves h on ln until ctx ends, then drains in-flight requests.
func serveHTTP(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
