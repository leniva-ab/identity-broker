package onboarding

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/url"
	"strings"

	"github.com/leniva-ab/identity-broker/internal/policy"
)

// autoSubmit posts the manifest form; its SHA-256 goes into the page's script-src.
const autoSubmit = `document.getElementById("f").submit()`

var pageTmpl = template.Must(template.New("page").Parse(
	`<!doctype html><html><head><meta charset="utf-8"><title>ibroker</title></head><body>` +
		`<form id="f" method="post" action="{{.Action}}">` +
		`<input type="hidden" name="manifest" value="{{.Manifest}}">` +
		`<noscript><button type="submit">Continue to GitHub</button></noscript></form>` +
		`<script>` + autoSubmit + `</script></body></html>`))

// manifestDoc is the JSON GitHub's manifest flow expects.
type manifestDoc struct {
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	RedirectURL        string            `json:"redirect_url"`
	Description        string            `json:"description,omitempty"`
	Public             bool              `json:"public"`
	DefaultPermissions map[string]string `json:"default_permissions"`
	DefaultEvents      []string          `json:"default_events"`
	HookAttributes     hookDoc           `json:"hook_attributes"`
}

type hookDoc struct {
	URL    string `json:"url"`
	Active bool   `json:"active"`
}

// buildManifest returns the bundle manifest of role with the fields the broker owns overridden;
// GitHub redirects the admin to the owner's agent, which holds the code and the key.
func buildManifest(m policy.Manifest, name, role, publicURL, agentURL, webhookURL string) manifestDoc {
	perms := make(map[string]string, len(m.DefaultPermissions))
	for k, v := range m.DefaultPermissions {
		perms[k] = v
	}
	events := append([]string{}, m.DefaultEvents...)
	if webhookURL == "" {
		webhookURL = publicURL + "/v1/webhooks/github"
	}
	return manifestDoc{
		Name: name, URL: publicURL, RedirectURL: strings.TrimRight(agentURL, "/") + "/callback",
		Description: m.Description, Public: false, DefaultPermissions: perms, DefaultEvents: events,
		HookAttributes: hookDoc{URL: webhookURL, Active: policy.WebhookRole(role)},
	}
}

func renderPage(action string, m manifestDoc) ([]byte, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, struct{ Action, Manifest string }{action, string(raw)}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// appsNewURL is where the manifest is posted: the owner's settings page for an organization
// or the personal settings page for a user.
func appsNewURL(web, kind, login, state string) string {
	web = strings.TrimRight(web, "/")
	path := "/settings/apps/new"
	if kind != "user" {
		path = "/organizations/" + url.PathEscape(login) + path
	}
	return web + path + "?state=" + url.QueryEscape(state)
}

// pageCSP allows only the form post to GitHub and the one inline script.
func pageCSP(web string) string {
	origin := web
	if u, err := url.Parse(web); err == nil && u.Scheme != "" && u.Host != "" {
		origin = u.Scheme + "://" + u.Host
	}
	sum := sha256.Sum256([]byte(autoSubmit))
	return "default-src 'none'; form-action " + origin + "; script-src 'sha256-" +
		base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
