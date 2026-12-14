package agent

import (
	"bytes"
	"html/template"
	"net/http"
)

// pageCSP forbids scripts, styles and framing; the only submit is the import form to this origin.
const pageCSP = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

var tmpl = template.Must(template.New("page").Parse(`<!doctype html><html><head><meta charset="utf-8"><title>ibroker onboarding agent</title></head><body>
{{define "done"}}<h1>{{.Heading}}</h1><p>{{.Message}}</p>
{{if .InstallURL}}<p>Install the App on the listed repositories only: <a href="{{.InstallURL}}">{{.InstallURL}}</a></p>{{end}}
{{if .Repositories}}<ul>{{range .Repositories}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Note}}<p>{{.Note}}</p>{{end}}{{end}}
{{define "form"}}<h1>Import the installer App key</h1>
<form method="post" action="/import?state={{.State}}" enctype="multipart/form-data">
<p><label>App ID <input name="app_id" inputmode="numeric" required></label></p>
<p><label>Private key file (.pem) <input type="file" name="key" required></label></p>
<p><button type="submit">Import</button></p></form>
<p>Delete the downloaded file and every other key of this App afterwards.</p>{{end}}
{{if .Form}}{{template "form" .}}{{else}}{{template "done" .}}{{end}}
</body></html>`))

type pageData struct {
	Form         bool
	State        string
	Heading      string
	Message      string
	InstallURL   string
	Repositories []string
	Note         string
}

func writePage(w http.ResponseWriter, status int, d pageData) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, d); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", pageCSP)
	// The callback URL carries the manifest code and the state.
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
