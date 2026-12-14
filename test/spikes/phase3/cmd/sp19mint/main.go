// Command sp19mint runs inside the agent's cloud identity for SP-19 and hands out the proof
// that internal/agent builds, so the spike tests the real token sources and not a copy.
//
//	sp19mint gcp   Cloud Run service: GET / answers the metadata ID token (audience SP19_AUDIENCE)
//	sp19mint aws   Lambda custom runtime: every invoke answers the presigned GetCallerIdentity proof
//
// The token is the response body. Run it only behind cloud IAM and pipe the answer to sp19verify.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"

	"github.com/leniva-ab/identity-broker/internal/agent"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "sp19mint:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	audience := os.Getenv("SP19_AUDIENCE")
	if len(args) != 1 || audience == "" {
		return errors.New("usage: SP19_AUDIENCE=<broker URL> sp19mint gcp|aws")
	}
	ctx := context.Background()
	switch args[0] {
	case "gcp":
		port := os.Getenv("PORT")
		if port == "" {
			port = "8080"
		}
		srv := &http.Server{Addr: ":" + port, Handler: tokenHandler(agent.GCPTokenSource(nil, "", audience)), ReadHeaderTimeout: 10 * time.Second}
		return srv.ListenAndServe()
	case "aws":
		cfg, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return err
		}
		return lambdaLoop(ctx, http.DefaultClient, os.Getenv("AWS_LAMBDA_RUNTIME_API"), agent.AWSTokenSource(cfg, audience))
	}
	return errors.New("mode must be gcp or aws")
}

func tokenHandler(src agent.TokenSource) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, err := src(r.Context())
		if err != nil {
			http.Error(w, "no token: "+err.Error(), http.StatusBadGateway)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, tok)
	})
}

// lambdaLoop is the minimal Lambda runtime API client: next invocation, then its response.
func lambdaLoop(ctx context.Context, c *http.Client, api string, src agent.TokenSource) error {
	if api == "" {
		return errors.New("AWS_LAMBDA_RUNTIME_API is not set: this mode runs only as a Lambda custom runtime")
	}
	base := "http://" + api + "/2018-06-01/runtime/invocation/"
	for {
		id, err := nextInvocation(ctx, c, base+"next")
		if err != nil {
			return err
		}
		tok, terr := src(ctx)
		path, body := base+id+"/response", ""
		if terr != nil {
			path = base + id + "/error"
			body = fmt.Sprintf(`{"errorMessage":%q,"errorType":"TokenSourceError"}`, terr.Error())
		} else if b, err := json.Marshal(tok); err == nil {
			body = string(b)
		}
		if err := post(ctx, c, path, body); err != nil {
			return err
		}
	}
}

func nextInvocation(ctx context.Context, c *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	id := resp.Header.Get("Lambda-Runtime-Aws-Request-Id")
	if resp.StatusCode != http.StatusOK || id == "" {
		return "", fmt.Errorf("runtime API next: %d", resp.StatusCode)
	}
	return id, nil
}

func post(ctx context.Context, c *http.Client, url, body string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("runtime API answered %d", resp.StatusCode)
	}
	return nil
}
