// Package awsx holds helpers shared by the AWS adapters.
package awsx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/leniva-ab/identity-broker/internal/core"
)

// NewConfig loads an SDK config for region. A non-empty endpoint means an emulator: every
// client gets it as BaseEndpoint and signs with random throwaway credentials, so no
// ambient credential can reach the endpoint. An empty endpoint uses the default chain.
func NewConfig(ctx context.Context, region, endpoint string) (aws.Config, error) {
	if region == "" {
		return aws.Config{}, errors.New("aws region is required")
	}
	if endpoint == "" {
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
		if err != nil {
			return aws.Config{}, fmt.Errorf("aws config: %w", err)
		}
		return cfg, nil
	}
	id, secret, err := randomKeyPair()
	if err != nil {
		return aws.Config{}, err
	}
	// An emulator config must not inherit anything ambient: no shared files (profiles can carry
	// real credentials and endpoint_url) and no env or profile endpoint overrides, which the
	// clients would otherwise prefer over BaseEndpoint.
	cfg, err := config.LoadDefaultConfig(ctx,
		config.WithRegion(region),
		config.WithSharedConfigFiles([]string{}),
		config.WithSharedCredentialsFiles([]string{}),
		config.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(id, secret, "")),
	)
	if err != nil {
		return aws.Config{}, fmt.Errorf("aws config: %w", err)
	}
	cfg.ConfigSources = nil
	cfg.BaseEndpoint = aws.String(endpoint)
	return cfg, nil
}

func randomKeyPair() (id, secret string, err error) {
	b := make([]byte, 30)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	return "DUMMY" + hex.EncodeToString(b[:8]), hex.EncodeToString(b[8:]), nil
}

// Code is the AWS error code of err, or "".
func Code(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return ""
}

var unavailableCodes = map[string]bool{
	"ThrottlingException": true, "Throttling": true, "ThrottledException": true,
	"RequestLimitExceeded": true, "TooManyRequestsException": true,
	"ProvisionedThroughputExceededException": true, "RequestThrottled": true,
	"KMSInternalException": true, "DependencyTimeoutException": true,
	"InternalServerError": true, "InternalFailure": true, "InternalServiceError": true,
	"ServiceUnavailable": true, "ServiceUnavailableException": true,
}

// Wrap adds the operation to err and marks throttling, 5xx, KMS internal and dependency
// timeouts and transport failures with core.ErrUnavailable.
func Wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	if unavailable(err) {
		return fmt.Errorf("%s: %w: %w", op, core.ErrUnavailable, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func unavailable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || unavailableCodes[Code(err)] {
		return true
	}
	var re *smithyhttp.ResponseError
	if errors.As(err, &re) && re.HTTPStatusCode() >= 500 {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}
