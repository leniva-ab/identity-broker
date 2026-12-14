// Package gcpsm is a core.SecretStore on Secret Manager.
package gcpsm

import (
	"context"
	"fmt"
	"hash/crc32"
	"regexp"
	"strings"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/gcpx"
	"google.golang.org/grpc/codes"
)

var (
	crcTable = crc32.MakeTable(crc32.Castagnoli)
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
)

// Store implements core.SecretStore. A name is the secret id; Put adds a version and Get reads latest.
type Store struct {
	client  *secretmanager.Client
	project string // "projects/<id>"
}

var _ core.SecretStore = (*Store)(nil)

// New creates a Store for a project id with a default client.
func New(ctx context.Context, projectID string) (*Store, error) {
	c, err := secretmanager.NewClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("secret manager client: %w", err)
	}
	return NewWithClient(c, "projects/"+projectID), nil
}

// NewWithClient wraps a client; project is "projects/<id>".
func NewWithClient(c *secretmanager.Client, project string) *Store {
	return &Store{client: c, project: strings.TrimRight(project, "/")}
}

// Close releases the client.
func (s *Store) Close() error { return s.client.Close() }

var absRe = regexp.MustCompile(`^(projects/[A-Za-z0-9_.:-]+)/secrets/([A-Za-z0-9_-]{1,255})$`)

func checkName(name string) error {
	if !nameRe.MatchString(name) && !absRe.MatchString(name) {
		return fmt.Errorf("invalid secret name %q", name)
	}
	return nil
}

// locate returns the project, secret id and full secret path of name: a bare name lives in
// the store's project, a "projects/<P>/secrets/<id>" name in the owner's.
func (s *Store) locate(name string) (project, id, path string) {
	if m := absRe.FindStringSubmatch(name); m != nil {
		return m[1], m[2], name
	}
	return s.project, name, s.project + "/secrets/" + name
}

func (s *Store) Get(ctx context.Context, name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	_, _, path := s.locate(name)
	resp, err := s.client.AccessSecretVersion(ctx, &secretmanagerpb.AccessSecretVersionRequest{
		Name: path + "/versions/latest",
	})
	if gcpx.Is(err, codes.NotFound) {
		return nil, fmt.Errorf("secret %q: %w", name, core.ErrNotFound)
	}
	if err != nil {
		return nil, gcpx.Wrap("secret manager access", err)
	}
	data := resp.GetPayload().GetData()
	if c := resp.GetPayload().DataCrc32C; c != nil && *c != int64(crc32.Checksum(data, crcTable)) {
		return nil, fmt.Errorf("secret %q: payload corrupted in transit", name)
	}
	return append([]byte(nil), data...), nil
}

func (s *Store) Put(ctx context.Context, name string, value []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	project, id, parent := s.locate(name)
	crc := int64(crc32.Checksum(value, crcTable))
	add := func() error {
		_, err := s.client.AddSecretVersion(ctx, &secretmanagerpb.AddSecretVersionRequest{
			Parent: parent,
			Payload: &secretmanagerpb.SecretPayload{
				Data:       value,
				DataCrc32C: &crc,
			},
		})
		return err
	}
	err := add()
	if gcpx.Is(err, codes.NotFound) {
		_, cerr := s.client.CreateSecret(ctx, &secretmanagerpb.CreateSecretRequest{
			Parent: project, SecretId: id,
			Secret: &secretmanagerpb.Secret{Replication: &secretmanagerpb.Replication{
				Replication: &secretmanagerpb.Replication_Automatic_{Automatic: &secretmanagerpb.Replication_Automatic{}},
			}},
		})
		if cerr != nil && !gcpx.Is(cerr, codes.AlreadyExists) {
			return gcpx.Wrap("secret manager create", cerr)
		}
		err = add()
	}
	return gcpx.Wrap("secret manager add version", err)
}
