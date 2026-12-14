package awskms

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/leniva-ab/identity-broker/internal/core"
)

// stub is an in-process KMS JSON endpoint: it answers each X-Amz-Target with a canned reply.
type stub struct {
	mu      sync.Mutex
	replies map[string]reply
	calls   []string
}

type reply struct {
	status int
	typ    string
	body   string
}

func newStub(t *testing.T, replies map[string]reply) *Custody {
	t.Helper()
	s := &stub{replies: replies}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.")
		s.mu.Lock()
		s.calls = append(s.calls, target)
		rp, ok := s.replies[target]
		s.mu.Unlock()
		if !ok {
			rp = reply{400, "UnknownOperationException", "{}"}
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		if rp.typ != "" {
			w.Header().Set("X-Amzn-ErrorType", rp.typ)
		}
		w.WriteHeader(rp.status)
		_, _ = w.Write([]byte(rp.body))
	}))
	t.Cleanup(srv.Close)
	cfg := aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String(srv.URL),
		Credentials:      credentials.NewStaticCredentialsProvider("dummy-id", "dummy-secret", ""),
		RetryMaxAttempts: 1,
	}
	return NewWithClient(kms.NewFromConfig(cfg))
}

func TestDescribeStates(t *testing.T) {
	cases := []struct {
		name string
		r    reply
		want core.KeyState
		err  bool
		un   bool
	}{
		{"enabled", reply{200, "", `{"KeyMetadata":{"KeyId":"k","KeyState":"Enabled"}}`}, core.KeyEnabled, false, false},
		{"pending import", reply{200, "", `{"KeyMetadata":{"KeyId":"k","KeyState":"PendingImport"}}`}, core.KeyEmpty, false, false},
		{"missing", reply{400, "NotFoundException", `{"__type":"NotFoundException"}`}, core.KeyMissing, false, false},
		{"disabled is an error", reply{200, "", `{"KeyMetadata":{"KeyId":"k","KeyState":"Disabled"}}`}, core.KeyMissing, true, false},
		{"unavailable", reply{400, "ThrottlingException", `{"__type":"ThrottlingException"}`}, core.KeyMissing, true, true},
		{"internal", reply{500, "KMSInternalException", `{"__type":"KMSInternalException"}`}, core.KeyMissing, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			k := newStub(t, map[string]reply{"DescribeKey": c.r})
			got, err := k.Describe(context.Background(), "ref")
			if (err != nil) != c.err || got != c.want {
				t.Fatalf("state=%v err=%v", got, err)
			}
			if c.un != errors.Is(err, core.ErrUnavailable) {
				t.Fatalf("unavailable=%v, err=%v", errors.Is(err, core.ErrUnavailable), err)
			}
		})
	}
}

func TestSignMapsUnavailable(t *testing.T) {
	for _, typ := range []string{"KMSInternalException", "DependencyTimeoutException", "ThrottlingException"} {
		k := newStub(t, map[string]reply{"Sign": {500, typ, `{"__type":"` + typ + `"}`}})
		_, err := k.SignPKCS1v15SHA256(context.Background(), "ref", [32]byte{})
		if !errors.Is(err, core.ErrUnavailable) {
			t.Errorf("%s: %v must be ErrUnavailable", typ, err)
		}
	}
	k := newStub(t, map[string]reply{"Sign": {400, "DisabledException", `{"__type":"DisabledException"}`}})
	if _, err := k.SignPKCS1v15SHA256(context.Background(), "ref", [32]byte{}); err == nil || errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("disabled key must fail closed, not as unavailable: %v", err)
	}
}

func TestBadKeyRefs(t *testing.T) {
	k := newStub(t, nil)
	for _, ref := range []string{"", "a b", "a/b", "alias/x", "../x"} {
		if _, err := k.Describe(context.Background(), ref); err == nil {
			t.Errorf("ref %q must be rejected", ref)
		}
		if _, err := k.SignPKCS1v15SHA256(context.Background(), ref, [32]byte{}); err == nil {
			t.Errorf("sign ref %q must be rejected", ref)
		}
	}
}

func TestImportRejectsNonRSA2048BeforeAnyCall(t *testing.T) {
	k := newStub(t, nil)
	if err := k.Import(context.Background(), "ref", []byte("not der")); err == nil {
		t.Fatal("garbage must fail")
	}
	p, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(p)
	if err := k.Import(context.Background(), "ref", der); err == nil || !strings.Contains(err.Error(), "RSA 2048") {
		t.Fatalf("3072 key: %v", err)
	}
}

func TestAbsoluteAliasRef(t *testing.T) {
	good := "arn:aws:kms:eu-north-1:123456789012:alias/42-release"
	if got, err := alias(good); err != nil || got != good {
		t.Fatalf("alias(%q) = %q, %v", good, got, err)
	}
	for _, ref := range []string{"arn:aws:kms:eu-north-1:123:alias/x", "arn:aws:kms:eu-north-1:123456789012:key/abc", "arn:aws:s3:::b"} {
		if _, err := alias(ref); err == nil {
			t.Errorf("ref %q must be rejected", ref)
		}
	}
}
