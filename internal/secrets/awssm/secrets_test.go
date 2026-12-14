package awssm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/leniva-ab/identity-broker/internal/core"
)

type reply struct {
	status int
	typ    string
	body   string
}

// newStub serves canned replies per operation and records the order of operations.
func newStub(t *testing.T, replies map[string][]reply) (*Store, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "secretsmanager.")
		mu.Lock()
		calls = append(calls, op)
		rs := replies[op]
		rp := reply{400, "UnknownOperationException", "{}"}
		if len(rs) > 0 {
			rp, replies[op] = rs[0], rs[1:]
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if rp.typ != "" {
			w.Header().Set("X-Amzn-ErrorType", rp.typ)
		}
		w.WriteHeader(rp.status)
		_, _ = w.Write([]byte(rp.body))
	}))
	t.Cleanup(srv.Close)
	c := secretsmanager.NewFromConfig(aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("dummy-id", "dummy-secret", ""),
	})
	return NewWithClient(c), &calls
}

var (
	notFound = reply{400, "ResourceNotFoundException", `{"__type":"ResourceNotFoundException"}`}
	ok       = reply{200, "", `{}`}
)

func TestGetNotFound(t *testing.T) {
	s, _ := newStub(t, map[string][]reply{"GetSecretValue": {notFound}})
	if _, err := s.Get(context.Background(), "x"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("err=%v, want ErrNotFound", err)
	}
}

func TestGetUnavailable(t *testing.T) {
	s, _ := newStub(t, map[string][]reply{"GetSecretValue": {{500, "InternalServiceError", `{"__type":"InternalServiceError"}`}}})
	if _, err := s.Get(context.Background(), "x"); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("err=%v, want ErrUnavailable", err)
	}
}

func TestPutCreatesOnlyWhenMissing(t *testing.T) {
	s, calls := newStub(t, map[string][]reply{"PutSecretValue": {ok}})
	if err := s.Put(context.Background(), "x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*calls, ","); got != "PutSecretValue" {
		t.Fatalf("calls=%s", got)
	}
	s, calls = newStub(t, map[string][]reply{"PutSecretValue": {notFound}, "CreateSecret": {ok}})
	if err := s.Put(context.Background(), "x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*calls, ","); got != "PutSecretValue,CreateSecret" {
		t.Fatalf("calls=%s", got)
	}
}

func TestPutLosingCreateRaceRetriesPut(t *testing.T) {
	exists := reply{400, "ResourceExistsException", `{"__type":"ResourceExistsException"}`}
	s, calls := newStub(t, map[string][]reply{"PutSecretValue": {notFound, ok}, "CreateSecret": {exists}})
	if err := s.Put(context.Background(), "x", []byte("v")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*calls, ","); got != "PutSecretValue,CreateSecret,PutSecretValue" {
		t.Fatalf("calls=%s", got)
	}
}

func TestBadNames(t *testing.T) {
	s, calls := newStub(t, nil)
	for _, n := range []string{"", "a/b", "a b"} {
		if _, err := s.Get(context.Background(), n); err == nil {
			t.Errorf("get %q", n)
		}
		if err := s.Put(context.Background(), n, nil); err == nil {
			t.Errorf("put %q", n)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("bad names reached the API: %v", *calls)
	}
}

func TestSecretARNName(t *testing.T) {
	arn := "arn:aws:secretsmanager:us-east-1:123456789012:secret:42-release-webhook"
	if err := checkName(arn); err != nil {
		t.Fatal(err)
	}
	if got := createName(arn); got != "42-release-webhook" {
		t.Fatalf("createName=%q", got)
	}
	if err := checkName("arn:aws:s3:::b"); err == nil {
		t.Fatal("foreign ARN must be rejected")
	}
	s, calls := newStub(t, map[string][]reply{"PutSecretValue": {notFound}, "CreateSecret": {ok}})
	s.WithAccount("123456789012")
	if err := s.Put(context.Background(), arn, []byte("v")); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*calls, ","); got != "PutSecretValue,CreateSecret" {
		t.Fatalf("calls=%s", got)
	}
}

func TestPutRefusesARNOutsideClientAccountOrRegion(t *testing.T) {
	for name, arn := range map[string]string{
		"other region":  "arn:aws:secretsmanager:eu-north-1:123456789012:secret:x-webhook",
		"other account": "arn:aws:secretsmanager:us-east-1:999999999999:secret:x-webhook",
	} {
		s, calls := newStub(t, map[string][]reply{"PutSecretValue": {notFound}, "CreateSecret": {ok}})
		s.WithAccount("123456789012")
		if err := s.Put(context.Background(), arn, []byte("v")); err == nil {
			t.Errorf("%s: put must fail", name)
		}
		if len(*calls) != 0 {
			t.Errorf("%s: no API call allowed, got %v", name, *calls)
		}
	}
}
