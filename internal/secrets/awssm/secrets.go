// Package awssm is a core.SecretStore on AWS Secrets Manager.
package awssm

import (
	"context"
	"fmt"
	"regexp"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/core"
)

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// Store implements core.SecretStore. A name is the secret name; Put adds a version and Get
// reads the AWSCURRENT one.
type Store struct {
	client  *secretsmanager.Client
	account string // the client's own account; ARNs of another account are refused on create
}

var _ core.SecretStore = (*Store)(nil)

// New creates a Store from an SDK config.
func New(cfg aws.Config) *Store { return NewWithClient(secretsmanager.NewFromConfig(cfg)) }

// NewWithClient wraps an existing client.
func NewWithClient(c *secretsmanager.Client) *Store { return &Store{client: c} }

// WithAccount records the account the client's credentials belong to, so Put may create a
// secret named by an ARN of that account.
func (s *Store) WithAccount(id string) *Store { s.account = id; return s }

// checkLocation refuses an ARN of another region or account: a create would otherwise land
// in the broker's own account under the ARN's name part.
func (s *Store) checkLocation(name string) error {
	m := arnLocRe.FindStringSubmatch(name)
	if m == nil {
		return nil
	}
	if m[1] != s.client.Options().Region || m[2] != s.account {
		return fmt.Errorf("secret %q is outside this client's region or account", name)
	}
	return nil
}

var arnLocRe = regexp.MustCompile(`^arn:aws:secretsmanager:([a-z0-9-]+):([0-9]{12}):secret:`)

var arnRe = regexp.MustCompile(`^arn:aws:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:([A-Za-z0-9_-]{1,255})$`)

// checkName accepts a bare secret name or a secret ARN without the random suffix.
func checkName(name string) error {
	if !nameRe.MatchString(name) && !arnRe.MatchString(name) {
		return fmt.Errorf("invalid secret name %q", name)
	}
	return nil
}

// createName is the name CreateSecret takes: the last part of an ARN, else name itself.
func createName(name string) string {
	if m := arnRe.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return name
}

func (s *Store) Get(ctx context.Context, name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	out, err := s.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId: aws.String(name), VersionStage: aws.String("AWSCURRENT"),
	})
	if awsx.Code(err) == "ResourceNotFoundException" {
		return nil, fmt.Errorf("secret %q: %w", name, core.ErrNotFound)
	}
	if err != nil {
		return nil, awsx.Wrap("secrets manager get", err)
	}
	if out.SecretBinary != nil {
		return append([]byte(nil), out.SecretBinary...), nil
	}
	return []byte(aws.ToString(out.SecretString)), nil
}

func (s *Store) Put(ctx context.Context, name string, value []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := s.checkLocation(name); err != nil {
		return err
	}
	put := func() error {
		_, err := s.client.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{
			SecretId: aws.String(name), SecretBinary: value,
		})
		return err
	}
	err := put()
	if awsx.Code(err) == "ResourceNotFoundException" {
		_, cerr := s.client.CreateSecret(ctx, &secretsmanager.CreateSecretInput{Name: aws.String(createName(name)), SecretBinary: value})
		switch {
		case cerr == nil:
			return nil
		case awsx.Code(cerr) == "ResourceExistsException":
			err = put() // another writer created it first
		default:
			return awsx.Wrap("secrets manager create", cerr)
		}
	}
	return awsx.Wrap("secrets manager put", err)
}
