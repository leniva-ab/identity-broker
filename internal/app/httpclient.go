package app

import (
	"net/http"
	"time"
)

// DefaultHTTPTimeout bounds every outbound call to GitHub and the OIDC issuer.
const DefaultHTTPTimeout = 15 * time.Second

// HTTPClient returns the client for outbound broker calls. It never follows a redirect, so a
// bearer token cannot be forwarded to another host.
func HTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
