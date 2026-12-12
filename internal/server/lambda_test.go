package server_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/leniva-ab/identity-broker/internal/server"
)

type runtimeAPI struct {
	event    string
	cancel   context.CancelFunc
	response chan string
	errBody  chan string
	served   bool
}

func (rt *runtimeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == "GET" && r.URL.Path == "/2018-06-01/runtime/invocation/next":
		if rt.served {
			<-r.Context().Done()
			return
		}
		rt.served = true
		w.Header().Set("Lambda-Runtime-Aws-Request-Id", "req-1")
		_, _ = io.WriteString(w, rt.event)
	case r.Method == "POST" && r.URL.Path == "/2018-06-01/runtime/invocation/req-1/response":
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(202)
		rt.response <- string(b)
		rt.cancel()
	case r.Method == "POST" && r.URL.Path == "/2018-06-01/runtime/invocation/req-1/error":
		b, _ := io.ReadAll(r.Body)
		w.WriteHeader(202)
		rt.errBody <- string(b)
		rt.cancel()
	default:
		w.WriteHeader(404)
	}
}

func runLambda(t *testing.T, event string, h http.Handler) (resp, errb string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ctx, stop := context.WithCancel(ctx)
	rt := &runtimeAPI{event: event, cancel: stop, response: make(chan string, 1), errBody: make(chan string, 1)}
	srv := httptest.NewServer(rt)
	defer srv.Close()
	t.Setenv("AWS_LAMBDA_RUNTIME_API", strings.TrimPrefix(srv.URL, "http://"))
	done := make(chan error, 1)
	go func() { done <- server.ServeLambda(ctx, h) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("ServeLambda: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout")
	}
	select {
	case resp = <-rt.response:
	case errb = <-rt.errBody:
	default:
	}
	return resp, errb
}

func TestLambdaEventRoundTrip(t *testing.T) {
	var gotBody, gotQuery, gotMethod, gotPath, gotAuth, gotHost string
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotQuery, gotMethod, gotPath = string(b), r.URL.RawQuery, r.Method, r.URL.Path
		gotAuth, gotHost = r.Header.Get("Authorization"), r.Host
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	ev := map[string]any{
		"version": "2.0", "rawPath": "/v1/tokens", "rawQueryString": "a=1&b=2",
		"headers":         map[string]string{"authorization": "Bearer zzz", "host": "broker.example"},
		"body":            base64.StdEncoding.EncodeToString([]byte(`{"role":"r"}`)),
		"isBase64Encoded": true,
		"requestContext":  map[string]any{"http": map[string]any{"method": "POST", "sourceIp": "1.2.3.4"}},
	}
	raw, _ := json.Marshal(ev)
	resp, errb := runLambda(t, string(raw), h)
	if errb != "" {
		t.Fatalf("error posted: %s", errb)
	}
	if gotBody != `{"role":"r"}` || gotQuery != "a=1&b=2" || gotMethod != "POST" || gotPath != "/v1/tokens" || gotAuth != "Bearer zzz" || gotHost != "broker.example" {
		t.Fatalf("request %q %q %q %q %q %q", gotBody, gotQuery, gotMethod, gotPath, gotAuth, gotHost)
	}
	var out struct {
		StatusCode      int               `json:"statusCode"`
		Headers         map[string]string `json:"headers"`
		Body            string            `json:"body"`
		IsBase64Encoded bool              `json:"isBase64Encoded"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil {
		t.Fatalf("%v: %s", err, resp)
	}
	if out.StatusCode != 201 || out.Body != `{"ok":true}` || out.IsBase64Encoded || out.Headers["Cache-Control"] != "no-store" || out.Headers["Content-Type"] != "application/json" {
		t.Fatalf("%+v", out)
	}
}

func TestLambdaBinaryResponseAndPlainBody(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if string(b) != "plain" {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte{0xff, 0xfe, 0x00})
	})
	raw := `{"rawPath":"/x","rawQueryString":"","headers":{},"body":"plain","isBase64Encoded":false,"requestContext":{"http":{"method":"POST"}}}`
	resp, _ := runLambda(t, raw, h)
	var out struct {
		StatusCode      int    `json:"statusCode"`
		Body            string `json:"body"`
		IsBase64Encoded bool   `json:"isBase64Encoded"`
	}
	if err := json.Unmarshal([]byte(resp), &out); err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(out.Body)
	if out.StatusCode != 200 || !out.IsBase64Encoded || err != nil || string(b) != "\xff\xfe\x00" {
		t.Fatalf("%+v", out)
	}
}

func TestLambdaBadEventPostsError(t *testing.T) {
	_, errb := runLambda(t, `not json`, http.NotFoundHandler())
	if errb == "" {
		t.Fatal("expected error post")
	}
}

func TestLambdaNoRuntimeAPI(t *testing.T) {
	t.Setenv("AWS_LAMBDA_RUNTIME_API", "")
	if err := server.ServeLambda(context.Background(), http.NotFoundHandler()); err == nil {
		t.Fatal("expected error")
	}
}
