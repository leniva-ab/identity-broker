package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

type delivery struct {
	body   []byte
	header http.Header
}

func TestForwardKeepsBodyBytes(t *testing.T) {
	secret := []byte("s3cret")
	// Key order, double spaces and a raw "<" must reach the broker byte for byte.
	body := []byte(`{"zeta":1,  "alpha":"<b>x</b>","nested":{"b":2,"a":[1, 2]}}`)
	sig := sign(secret, body)

	got := make(chan delivery, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- delivery{b, r.Header.Clone()}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer target.Close()

	smee := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/event-stream" {
			http.Error(w, "accept", http.StatusNotAcceptable)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		fmt.Fprint(w, "event: ready\ndata: {}\n\n")
		fmt.Fprint(w, "event: ping\ndata: {}\n\n")
		// The data field is split over two lines: the SSE parser must join them with a newline.
		fmt.Fprintf(w, "data: {\"x-github-event\":\"deployment_protection_rule\",\"x-github-delivery\":\"d-1\",\n"+
			"data: \"x-hub-signature-256\":%q,\"content-type\":\"application/json\",\"query\":{},\"body\":%s,\"timestamp\":1}\n\n", sig, body)
		fl.Flush()
		<-r.Context().Done()
	}))
	defer smee.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- run(ctx, smee.URL+"/chan", target.URL, io.Discard) }()

	select {
	case d := <-got:
		if string(d.body) != string(body) {
			t.Fatalf("body re-encoded:\n got %s\nwant %s", d.body, body)
		}
		if h := d.header.Get("X-Hub-Signature-256"); h != sig || sign(secret, d.body) != h {
			t.Fatalf("signature %q does not match the forwarded body", h)
		}
		if d.header.Get("X-GitHub-Event") != "deployment_protection_rule" || d.header.Get("X-GitHub-Delivery") != "d-1" {
			t.Fatalf("x-github headers lost: %v", d.header)
		}
		if ct := d.header.Get("Content-Type"); ct != "application/json" {
			t.Fatalf("content-type %q", ct)
		}
	case err := <-errc:
		t.Fatalf("run ended early: %v", err)
	case <-ctx.Done():
		t.Fatal("no delivery")
	}
	cancel()
	if err := <-errc; err != nil && !strings.Contains(err.Error(), "context") {
		t.Fatalf("run: %v", err)
	}
}
