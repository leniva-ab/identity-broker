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

	"github.com/leniva-ab/identity-broker/internal/app"
	auditmem "github.com/leniva-ab/identity-broker/internal/audit/memory"
	"github.com/leniva-ab/identity-broker/internal/config"
	custodyfake "github.com/leniva-ab/identity-broker/internal/custody/fake"
	idgithub "github.com/leniva-ab/identity-broker/internal/identity/github"
	scmgithub "github.com/leniva-ab/identity-broker/internal/scm/github"
	secretsmem "github.com/leniva-ab/identity-broker/internal/secrets/memory"
	"github.com/leniva-ab/identity-broker/internal/server"
	storemem "github.com/leniva-ab/identity-broker/internal/store/memory"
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
	bundles, err := app.LoadBundles(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.Cloud != "local" {
		return nil, fmt.Errorf("cloud %q: cloud adapter not built yet", cfg.Cloud)
	}
	custody := custodyfake.New()
	return app.Build(cfg, bundles, app.Adapters{
		Verifier: idgithub.NewVerifier(idgithub.VerifierOptions{
			Issuer: cfg.OIDCIssuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL,
		}),
		Custody: custody, Store: storemem.NewStore(), Audit: auditmem.NewAudit(),
		SCM: scmgithub.New(cfg.GitHubAPI, nil), Secrets: secretsmem.NewSecrets(),
		// The in-memory custody has no slots; a local run creates the empty slots it onboards into.
		Slots: custody,
	}, version), nil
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
