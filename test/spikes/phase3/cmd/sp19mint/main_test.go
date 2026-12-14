package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestTokenHandler(t *testing.T) {
	ok := httptest.NewRecorder()
	tokenHandler(func(context.Context) (string, error) { return "tok", nil }).ServeHTTP(ok, httptest.NewRequest(http.MethodGet, "/", nil))
	if ok.Code != 200 || ok.Body.String() != "tok" {
		t.Fatalf("%d %q", ok.Code, ok.Body.String())
	}
	bad := httptest.NewRecorder()
	tokenHandler(func(context.Context) (string, error) { return "", errors.New("boom") }).ServeHTTP(bad, httptest.NewRequest(http.MethodGet, "/", nil))
	if bad.Code != http.StatusBadGateway {
		t.Fatalf("%d", bad.Code)
	}
}

func TestLambdaLoop(t *testing.T) {
	var mu sync.Mutex
	var posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/next") {
			if len(posts) > 0 {
				http.Error(w, "stop", http.StatusGone)
				return
			}
			w.Header().Set("Lambda-Runtime-Aws-Request-Id", "req1")
			return
		}
		b := make([]byte, 64)
		n, _ := r.Body.Read(b)
		posts = append(posts, r.URL.Path+" "+string(b[:n]))
	}))
	defer srv.Close()
	err := lambdaLoop(context.Background(), srv.Client(), strings.TrimPrefix(srv.URL, "http://"), func(context.Context) (string, error) { return "proof", nil })
	if err == nil || len(posts) != 1 || posts[0] != `/2018-06-01/runtime/invocation/req1/response "proof"` {
		t.Fatalf("err=%v posts=%v", err, posts)
	}
}
