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

	"github.com/leniva-ab/identity-broker/internal/agentid"
	"github.com/leniva-ab/identity-broker/internal/app"
	"github.com/leniva-ab/identity-broker/internal/config"
	idgithub "github.com/leniva-ab/identity-broker/internal/identity/github"
	"github.com/leniva-ab/identity-broker/internal/oplog"
	scmgithub "github.com/leniva-ab/identity-broker/internal/scm/github"
	"github.com/leniva-ab/identity-broker/internal/server"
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
	h, err := buildHandler(context.Background(), path, stderr)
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
func buildHandler(ctx context.Context, cfgPath string, stderr io.Writer) (http.Handler, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	if cfg.Mode == "onboarding-agent" {
		return app.BuildAgent(ctx, cfg, scmgithub.New(cfg.GitHubAPI, app.HTTPClient(app.DefaultHTTPTimeout)), stderr)
	}
	bundles, err := app.LoadBundles(cfg)
	if err != nil {
		return nil, err
	}
	ad, err := app.CloudAdapters(ctx, cfg, stderr)
	if err != nil {
		return nil, err
	}
	ad.Verifier = idgithub.NewVerifier(idgithub.VerifierOptions{
		Issuer: cfg.OIDCIssuer, Audience: cfg.Audience, JWKSURL: cfg.JWKSURL,
		HTTPClient: app.HTTPClient(app.DefaultHTTPTimeout),
	})
	fakeID, err := app.FakeAgentIdentity(cfg, stderr)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.Cloud == "local" || fakeID:
		ad.Agent = agentid.NewFake(ad.Verifier)
	case cfg.Cloud == "gcp":
		ad.Agent = agentid.NewGCP(cfg.PublicURL)
	case cfg.Cloud == "aws":
		ad.Agent = agentid.NewAWS(cfg.PublicURL, app.HTTPClient(app.DefaultHTTPTimeout))
	}
	ad.Logger = oplog.New(stderr)
	ad.SCM = scmgithub.New(cfg.GitHubAPI, app.HTTPClient(app.DefaultHTTPTimeout))
	return app.Build(cfg, bundles, ad, version), nil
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
