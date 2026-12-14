package agent_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/leniva-ab/identity-broker/internal/agent"
	"github.com/leniva-ab/identity-broker/internal/agentid"
)

func TestGCPTokenSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Query().Get("audience") != "https://broker.example.test" ||
			!strings.HasSuffix(r.URL.Path, "/service-accounts/default/identity") {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "id-token\n")
	}))
	defer srv.Close()
	tok, err := agent.GCPTokenSource(srv.Client(), srv.URL, "https://broker.example.test")(context.Background())
	if err != nil || tok != "id-token" {
		t.Fatalf("token %q err %v", tok, err)
	}
	if _, err := agent.GCPTokenSource(srv.Client(), srv.URL, "other")(context.Background()); err == nil {
		t.Fatal("expected failure for a refused request")
	}
}

// stsStub plays STS: it answers GetCallerIdentity only when the proof URL reaches it.
type stsStub struct{}

func (stsStub) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	if req.URL.Query().Get("Action") != "GetCallerIdentity" {
		rec.WriteHeader(http.StatusBadRequest)
	} else {
		_, _ = io.WriteString(rec, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:sts::123456789012:assumed-role/agent/session</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	}
	return rec.Result(), nil
}

func TestAWSTokenSourceIsWhatTheBrokerAccepts(t *testing.T) {
	cfg := aws.Config{
		Region:      "eu-north-1",
		Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secretexample", ""),
	}
	const audience = "https://broker.example.test"
	tok, err := agent.AWSTokenSource(cfg, audience)(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ver := agentid.NewAWS(audience, &http.Client{Transport: stsStub{}})
	p, err := ver.Verify(context.Background(), tok)
	if err != nil || p.AWSRoleARN != "arn:aws:iam::123456789012:role/agent" {
		t.Fatalf("principal %+v err %v", p, err)
	}
	// A proof made for this broker is refused by another one.
	if _, err := agentid.NewAWS("https://elsewhere.example.test", &http.Client{Transport: stsStub{}}).Verify(context.Background(), tok); err == nil {
		t.Fatal("proof accepted for another audience")
	}
}

func TestLocalTokenSource(t *testing.T) {
	var got map[string]map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, `{"token":"fake-token"}`)
	}))
	defer srv.Close()
	now := func() time.Time { return time.Unix(1_000_000, 0) }
	tok, err := agent.LocalTokenSource(srv.Client(), srv.URL, map[string]any{"sub": "agent@acme.test", "exp": 5}, now)(context.Background())
	if err != nil || tok != "fake-token" {
		t.Fatalf("token %q err %v", tok, err)
	}
	c := got["claims"]
	if c["sub"] != "agent@acme.test" || c["exp"] != float64(5) || c["iat"] != float64(1_000_000) {
		t.Fatalf("claims %v", c)
	}
}
