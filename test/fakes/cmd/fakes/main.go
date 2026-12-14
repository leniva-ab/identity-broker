// Command fakes runs the fake GitHub Actions OIDC issuer and the fake GitHub API as separate
// HTTPS servers for the compose end-to-end suite, plus a plain-HTTP control API the test uses
// to seed and inspect them. It is test-only: the control API has no authentication and must stay
// on the compose network (the compose file publishes it on loopback only).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	fakegh "github.com/leniva-ab/identity-broker/test/fakes/github"
	"github.com/leniva-ab/identity-broker/test/fakes/oidc"
)

const usage = `usage:
  fakes serve [flags]
  fakes certs -out DIR -hosts a,b,127.0.0.1
  fakes healthcheck URL`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = runServe(args[1:])
	case "certs":
		err = runCerts(args[1:])
	case "healthcheck":
		err = runHealthcheck(args[1:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return 0
}

// panicTB lets the fakes, which take a testing-style handle, run outside a test: a fatal error
// panics and the control handler turns it into a 500.
type panicTB struct{}

func (panicTB) Helper()                   {}
func (panicTB) Cleanup(func())            {}
func (panicTB) Fatalf(f string, a ...any) { panic(fmt.Sprintf(f, a...)) }

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	oidcAddr := fs.String("oidc-addr", ":8441", "listen address of the fake OIDC issuer (HTTPS)")
	ghAddr := fs.String("github-addr", ":8442", "listen address of the fake GitHub (HTTPS)")
	ctlAddr := fs.String("control-addr", ":8443", "listen address of the control API (plain HTTP)")
	ctlTLSAddr := fs.String("control-tls-addr", ":8444", "listen address of the same control API over HTTPS, for the onboarding agent's token request")
	oidcURL := fs.String("oidc-url", "", "URL the broker reaches the issuer under (required)")
	ghURL := fs.String("github-url", "", "URL the broker reaches GitHub under (required)")
	cert := fs.String("tls-cert", "", "certificate file (required)")
	key := fs.String("tls-key", "", "key file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *oidcURL == "" || *ghURL == "" || *cert == "" || *key == "" {
		return errors.New("-oidc-url, -github-url, -tls-cert and -tls-key are required")
	}
	iss := oidc.NewStandalone(panicTB{}, strings.TrimRight(*oidcURL, "/"))
	gh := fakegh.NewStandalone(strings.TrimRight(*ghURL, "/"))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	errc := make(chan error, 4)
	var servers []*http.Server
	start := func(addr string, h http.Handler, tls bool) error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, srv)
		go func() {
			if tls {
				errc <- srv.ServeTLS(ln, *cert, *key)
			} else {
				errc <- srv.Serve(ln)
			}
		}()
		return nil
	}
	if err := start(*oidcAddr, iss.Handler(), true); err != nil {
		return err
	}
	if err := start(*ghAddr, gh.Handler(), true); err != nil {
		return err
	}
	ctl := newControl(iss, gh)
	if err := start(*ctlAddr, ctl, false); err != nil {
		return err
	}
	if err := start(*ctlTLSAddr, ctl, true); err != nil {
		return err
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
	return nil
}

// runHealthcheck exists because the image has no shell or curl for a compose healthcheck.
func runHealthcheck(args []string) error {
	if len(args) != 1 {
		return errors.New(usage)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, args[0], nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
