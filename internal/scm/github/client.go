// Package github is the broker's only client of the GitHub API.
package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/core"
)

const (
	maxBody  = 10 << 20
	maxPages = 100
)

// Client talks to one GitHub API base URL.
type Client struct {
	base *url.URL
	hc   *http.Client
}

var _ core.SCM = (*Client)(nil)

// New returns a client for baseURL (for example https://api.github.com).
// A malformed baseURL makes every call fail.
func New(baseURL string, hc *http.Client) *Client {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Scheme == "" || u.Host == "" {
		u = nil
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	return &Client{base: u, hc: hc}
}

// statusError carries only the status, never a response body.
type statusError struct {
	method, path string
	status       int
	unavailable  bool
}

func (e *statusError) Error() string {
	return fmt.Sprintf("github %s %s: status %d", e.method, e.path, e.status)
}

func (e *statusError) Unwrap() error {
	if e.unavailable {
		return core.ErrUnavailable
	}
	return nil
}

func statusOf(err error) int {
	var se *statusError
	if errors.As(err, &se) {
		return se.status
	}
	return 0
}

func (c *Client) sameHost(u *url.URL) bool {
	return c.base != nil && u.User == nil && u.Scheme == c.base.Scheme && u.Host == c.base.Host
}

// do sends one request to an absolute URL on the base host. An empty bearer sends no Authorization.
func (c *Client) do(ctx context.Context, method, rawURL, bearer string, in, out any) (http.Header, error) {
	if c.base == nil {
		return nil, errors.New("github: invalid base url")
	}
	u, err := url.Parse(rawURL)
	if err != nil || !c.sameHost(u) {
		return nil, errors.New("github: url outside base host")
	}
	var rd io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, fmt.Errorf("github: encode request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return nil, errors.New("github: build request")
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		// url.Error text can embed the request URL; keep only the class of failure.
		return nil, fmt.Errorf("github %s %s: transport error: %w", method, u.Path, core.ErrUnavailable)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("github %s %s: read body: %w", method, u.Path, core.ErrUnavailable)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		st := resp.StatusCode
		limited := st == http.StatusForbidden &&
			(resp.Header.Get("X-RateLimit-Remaining") == "0" || resp.Header.Get("Retry-After") != "")
		return resp.Header, &statusError{method, u.Path, st, st >= 500 || st == http.StatusTooManyRequests || limited}
	}
	if len(data) > maxBody {
		return nil, fmt.Errorf("github %s %s: response too large", method, u.Path)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, fmt.Errorf("github %s %s: decode response", method, u.Path)
		}
	}
	return resp.Header, nil
}

func (c *Client) get(ctx context.Context, path, bearer string, out any) error {
	if c.base == nil {
		return errors.New("github: invalid base url")
	}
	_, err := c.do(ctx, http.MethodGet, c.base.String()+path, bearer, nil, out)
	return err
}

// paged walks every page of path, calling fn with each raw body. It follows
// Link rel="next" only on the base host and fails closed otherwise.
func (c *Client) paged(ctx context.Context, path, bearer string, fn func(body json.RawMessage) error) error {
	if c.base == nil {
		return errors.New("github: invalid base url")
	}
	next := c.base.String() + path
	for range maxPages {
		var body json.RawMessage
		h, err := c.do(ctx, http.MethodGet, next, bearer, nil, &body)
		if err != nil {
			return err
		}
		if err := fn(body); err != nil {
			return err
		}
		n := nextLink(h.Get("Link"))
		if n == "" {
			return nil
		}
		u, err := url.Parse(n)
		if err != nil || !c.sameHost(u) {
			return errors.New("github: pagination link leaves base host")
		}
		next = u.String()
	}
	return errors.New("github: too many pages")
}

func nextLink(h string) string {
	for part := range strings.SplitSeq(h, ",") {
		target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
		if !ok || !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}
		for p := range strings.SplitSeq(params, ";") {
			if strings.ReplaceAll(strings.TrimSpace(p), " ", "") == `rel="next"` {
				return target[1 : len(target)-1]
			}
		}
	}
	return ""
}

// validSegment rejects what could change the request path: empty, dot
// segments, slashes and control characters.
func validSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if r == '/' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// repoPath validates owner/name and escapes each part.
func repoPath(full string) (string, error) {
	owner, name, ok := strings.Cut(full, "/")
	if !ok || !validSegment(owner) || !validSegment(name) {
		return "", errors.New("github: invalid repository name")
	}
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name), nil
}

func validID(n int64) error {
	if n <= 0 {
		return errors.New("github: id must be positive")
	}
	return nil
}

// validRef rejects names git check-ref-format would reject.
func validRef(ref string) bool {
	if ref == "" || ref == "@" || ref[0] == '-' || strings.HasSuffix(ref, "/") ||
		strings.Contains(ref, "..") || strings.Contains(ref, "@{") {
		return false
	}
	for _, r := range ref {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(" ~^:?*[\\", r) {
			return false
		}
	}
	for seg := range strings.SplitSeq(ref, "/") {
		if seg == "" || seg[0] == '.' || strings.HasSuffix(seg, ".lock") || strings.HasSuffix(seg, ".") {
			return false
		}
	}
	return true
}

func validSHA(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
