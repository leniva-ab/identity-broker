package awsx

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"

	"context"
	"errors"
	"fmt"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"net"
	"net/http"
	"testing"

	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/leniva-ab/identity-broker/internal/core"
)

func TestWrapUnavailable(t *testing.T) {
	api := func(code string) error { return &smithy.GenericAPIError{Code: code, Message: "m"} }
	status := func(n int) error {
		return &smithyhttp.ResponseError{Response: &smithyhttp.Response{Response: &http.Response{StatusCode: n}}, Err: errors.New("x")}
	}
	for name, err := range map[string]error{
		"throttling":   api("ThrottlingException"),
		"kms internal": api("KMSInternalException"),
		"dep timeout":  api("DependencyTimeoutException"),
		"ddb limit":    api("ProvisionedThroughputExceededException"),
		"5xx":          status(503),
		"deadline":     context.DeadlineExceeded,
		"net":          &net.OpError{Op: "dial", Err: errors.New("refused")},
	} {
		if got := Wrap("op", err); !errors.Is(got, core.ErrUnavailable) {
			t.Errorf("%s: %v must be unavailable", name, got)
		}
	}
	for name, err := range map[string]error{
		"not found": api("NotFoundException"),
		"4xx":       status(400),
		"plain":     errors.New("boom"),
	} {
		got := Wrap("op", err)
		if errors.Is(got, core.ErrUnavailable) {
			t.Errorf("%s: must not be unavailable", name)
		}
		if !errors.Is(got, err) {
			t.Errorf("%s: cause lost", name)
		}
	}
	if Wrap("op", nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestCode(t *testing.T) {
	err := fmt.Errorf("w: %w", &smithy.GenericAPIError{Code: "ResourceNotFoundException"})
	if Code(err) != "ResourceNotFoundException" || Code(errors.New("x")) != "" {
		t.Fatal("Code")
	}
}

func TestNewConfigEndpointUsesRandomStaticCredentials(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", "/dev/null")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/dev/null")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	cfgA, err := NewConfig(context.Background(), "us-east-1", "https://127.0.0.1:9297")
	if err != nil {
		t.Fatal(err)
	}
	if cfgA.BaseEndpoint == nil || *cfgA.BaseEndpoint != "https://127.0.0.1:9297" {
		t.Fatalf("base endpoint = %v", cfgA.BaseEndpoint)
	}
	a, err := cfgA.Credentials.Retrieve(context.Background())
	if err != nil || a.AccessKeyID == "" || a.SecretAccessKey == "" || a.Source != "StaticCredentials" {
		t.Fatalf("creds %+v err %v", a, err)
	}
	cfgB, _ := NewConfig(context.Background(), "us-east-1", "https://127.0.0.1:9297")
	b, _ := cfgB.Credentials.Retrieve(context.Background())
	if a.SecretAccessKey == b.SecretAccessKey {
		t.Fatal("credentials must be random per config")
	}
}

func TestNewConfigNeedsRegion(t *testing.T) {
	if _, err := NewConfig(context.Background(), "", ""); err == nil {
		t.Fatal("region is required")
	}
}

// TestNewConfigEndpointIgnoresAmbientConfig: a profile file and endpoint env vars that point
// elsewhere must not redirect an emulator client.
func TestNewConfigEndpointIgnoresAmbientConfig(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		_, _ = w.Write([]byte(`{"KeyMetadata":{"KeyId":"k","KeyState":"Enabled"}}`))
	}))
	defer srv.Close()
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request reached an endpoint from ambient config")
	}))
	defer other.Close()

	dir := t.TempDir()
	cfgFile := filepath.Join(dir, "config")
	credFile := filepath.Join(dir, "credentials")
	prof := "[default]\nregion = eu-west-1\nendpoint_url = " + other.URL + "\n"
	if err := os.WriteFile(cfgFile, []byte(prof), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credFile, []byte("[default]\naws_access_key_id = fromfile\naws_secret_access_key = fromfile\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", cfgFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credFile)
	t.Setenv("AWS_ENDPOINT_URL", other.URL)
	t.Setenv("AWS_ENDPOINT_URL_KMS", other.URL)

	cfg, err := NewConfig(context.Background(), "us-east-1", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := cfg.Credentials.Retrieve(context.Background())
	if err != nil || creds.AccessKeyID == "fromfile" {
		t.Fatalf("credentials came from a shared file: %+v %v", creds, err)
	}
	if cfg.Region != "us-east-1" {
		t.Fatalf("region %q came from the profile", cfg.Region)
	}
	c := kms.NewFromConfig(cfg, func(o *kms.Options) { o.RetryMaxAttempts = 1 })
	if _, err := c.DescribeKey(context.Background(), &kms.DescribeKeyInput{KeyId: aws.String("k")}); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Fatalf("emulator endpoint hit %d times, want 1", hits.Load())
	}
}
