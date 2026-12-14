package gcpsm

import (
	"context"
	"errors"
	"hash/crc32"
	"net"
	"strings"
	"sync"
	"testing"

	secretmanager "cloud.google.com/go/secretmanager/apiv1"
	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/leniva-ab/identity-broker/internal/contracttest"
	"github.com/leniva-ab/identity-broker/internal/core"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

const testProject = "projects/p"

// fakeSM is an in-process Secret Manager keeping every version of every secret.
type fakeSM struct {
	secretmanagerpb.UnimplementedSecretManagerServiceServer
	mu       sync.Mutex
	secrets  map[string][][]byte
	failWith error
	creates  int
}

func newFakeSM(t *testing.T) (*fakeSM, *secretmanager.Client) {
	t.Helper()
	f := &fakeSM{secrets: map[string][][]byte{}}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	secretmanagerpb.RegisterSecretManagerServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := secretmanager.NewClient(context.Background(), option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); srv.Stop() })
	return f, c
}

func (f *fakeSM) CreateSecret(_ context.Context, r *secretmanagerpb.CreateSecretRequest) (*secretmanagerpb.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Secret.GetReplication().GetAutomatic() == nil {
		return nil, status.Error(codes.InvalidArgument, "replication must be automatic")
	}
	name := r.Parent + "/secrets/" + r.SecretId
	if _, ok := f.secrets[name]; ok {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	f.creates++
	f.secrets[name] = nil
	return &secretmanagerpb.Secret{Name: name}, nil
}

func (f *fakeSM) AddSecretVersion(_ context.Context, r *secretmanagerpb.AddSecretVersionRequest) (*secretmanagerpb.SecretVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return nil, f.failWith
	}
	vs, ok := f.secrets[r.Parent]
	if !ok {
		return nil, status.Error(codes.NotFound, "no such secret")
	}
	if c := r.Payload.DataCrc32C; c == nil || *c != int64(crc32.Checksum(r.Payload.Data, crc32.MakeTable(crc32.Castagnoli))) {
		return nil, status.Error(codes.InvalidArgument, "crc mismatch")
	}
	f.secrets[r.Parent] = append(vs, append([]byte(nil), r.Payload.Data...))
	return &secretmanagerpb.SecretVersion{Name: r.Parent + "/versions/x"}, nil
}

func (f *fakeSM) AccessSecretVersion(_ context.Context, r *secretmanagerpb.AccessSecretVersionRequest) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failWith != nil {
		return nil, f.failWith
	}
	name, ver, ok := strings.Cut(r.Name, "/versions/")
	vs := f.secrets[name]
	if !ok || ver != "latest" || len(vs) == 0 {
		return nil, status.Error(codes.NotFound, "no such secret version")
	}
	data := vs[len(vs)-1]
	crc := int64(crc32.Checksum(data, crc32.MakeTable(crc32.Castagnoli)))
	return &secretmanagerpb.AccessSecretVersionResponse{
		Name: r.Name,
		Payload: &secretmanagerpb.SecretPayload{
			Data:       data,
			DataCrc32C: &crc,
		},
	}, nil
}

// TestSecretsContract_FakeServer runs the shared SecretStore suite against an in-process
// Secret Manager fake; the real API is only exercised in Phase 3.
func TestSecretsContract_FakeServer(t *testing.T) {
	contracttest.RunSecretStore(t, func(t *testing.T) core.SecretStore {
		_, c := newFakeSM(t)
		return NewWithClient(c, testProject)
	})
}

// TestPutAddsVersionsToOneSecret_FakeServer: real API only in Phase 3.
func TestPutAddsVersionsToOneSecret_FakeServer(t *testing.T) {
	f, c := newFakeSM(t)
	s := NewWithClient(c, testProject)
	for _, v := range []string{"a", "b", "c"} {
		if err := s.Put(context.Background(), "n", []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.creates != 1 || len(f.secrets[testProject+"/secrets/n"]) != 3 {
		t.Fatalf("creates=%d versions=%d, want 1 secret with 3 versions", f.creates, len(f.secrets[testProject+"/secrets/n"]))
	}
}

// TestTransientErrorsMapToErrUnavailable_FakeServer: real API only in Phase 3.
func TestTransientErrorsMapToErrUnavailable_FakeServer(t *testing.T) {
	f, c := newFakeSM(t)
	c.CallOptions.AccessSecretVersion = nil
	c.CallOptions.AddSecretVersion = nil
	s := NewWithClient(c, testProject)
	f.failWith = status.Error(codes.Unavailable, "down")
	if _, err := s.Get(context.Background(), "n"); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("get: %v", err)
	}
	if err := s.Put(context.Background(), "n", []byte("x")); !errors.Is(err, core.ErrUnavailable) {
		t.Fatalf("put: %v", err)
	}
	f.failWith = status.Error(codes.PermissionDenied, "no")
	if _, err := s.Get(context.Background(), "n"); err == nil || errors.Is(err, core.ErrUnavailable) || errors.Is(err, core.ErrNotFound) {
		t.Fatalf("permission denied: %v", err)
	}
}

func TestBadNames_FakeServer(t *testing.T) {
	_, c := newFakeSM(t)
	s := NewWithClient(c, testProject)
	for _, n := range []string{"", "a/b", "a b"} {
		if _, err := s.Get(context.Background(), n); err == nil || errors.Is(err, core.ErrNotFound) {
			t.Fatalf("name %q: err=%v, want a plain validation error", n, err)
		}
		if err := s.Put(context.Background(), n, []byte("x")); err == nil {
			t.Fatalf("put name %q must fail", n)
		}
	}
}

func TestAbsoluteSecretName(t *testing.T) {
	f, c := newFakeSM(t)
	s := NewWithClient(c, testProject)
	name := "projects/owner/secrets/42-release-webhook"
	if err := s.Put(context.Background(), name, []byte("v")); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.secrets[name]; !ok {
		t.Fatalf("secret not stored under owner project: %v", f.secrets)
	}
	got, err := s.Get(context.Background(), name)
	if err != nil || string(got) != "v" {
		t.Fatalf("get = %q, %v", got, err)
	}
	if err := checkName("projects/o/other/x"); err == nil {
		t.Fatal("malformed absolute name must be rejected")
	}
}
