package awsx

import (
	"context"
	"errors"
	"fmt"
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
