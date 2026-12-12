package gcpkms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"net"
	"sync"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/leniva-ab/identity-broker/internal/kwp"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const testKeyRing = "projects/p/locations/l/keyRings/r"

type fakeVersion struct {
	name  string
	state kmspb.CryptoKeyVersion_CryptoKeyVersionState
	key   *rsa.PrivateKey
}

type fakeJob struct {
	job      *kmspb.ImportJob
	priv     *rsa.PrivateKey
	getCalls int
}

// fakeKMS is an in-process Cloud KMS. It unwraps imported key material with the import
// job's private key, exactly as the real service would.
type fakeKMS struct {
	kmspb.UnimplementedKeyManagementServiceServer

	mu          sync.Mutex
	keys        map[string][]*fakeVersion
	jobs        map[string]*fakeJob
	imports     []*kmspb.ImportCryptoKeyVersionRequest
	jobRequests []*kmspb.CreateImportJobRequest
	pendingGets int
	failImport  bool
	signErr     error
	listCalls   int
}

func newFakeKMS(t *testing.T) (*fakeKMS, *kms.KeyManagementClient) {
	t.Helper()
	f := &fakeKMS{keys: map[string][]*fakeVersion{}, jobs: map[string]*fakeJob{}, pendingGets: 2}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	kmspb.RegisterKeyManagementServiceServer(srv, f)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := kms.NewKeyManagementClient(context.Background(), option.WithGRPCConn(conn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); srv.Stop() })
	return f, c
}

func (f *fakeKMS) createKey(ref string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[testKeyRing+"/cryptoKeys/"+ref] = nil
}

func (f *fakeKMS) GetCryptoKey(_ context.Context, r *kmspb.GetCryptoKeyRequest) (*kmspb.CryptoKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.keys[r.Name]; !ok {
		return nil, status.Error(codes.NotFound, "no such key")
	}
	return &kmspb.CryptoKey{Name: r.Name}, nil
}

func (f *fakeKMS) ListCryptoKeyVersions(_ context.Context, r *kmspb.ListCryptoKeyVersionsRequest) (*kmspb.ListCryptoKeyVersionsResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	vs, ok := f.keys[r.Parent]
	if !ok {
		return nil, status.Error(codes.NotFound, "no such key")
	}
	out := &kmspb.ListCryptoKeyVersionsResponse{}
	for _, v := range vs {
		out.CryptoKeyVersions = append(out.CryptoKeyVersions, &kmspb.CryptoKeyVersion{Name: v.name, State: v.state})
	}
	return out, nil
}

func (f *fakeKMS) GetCryptoKeyVersion(_ context.Context, r *kmspb.GetCryptoKeyVersionRequest) (*kmspb.CryptoKeyVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, vs := range f.keys {
		for _, v := range vs {
			if v.name == r.Name {
				if v.state == kmspb.CryptoKeyVersion_PENDING_IMPORT {
					v.state = kmspb.CryptoKeyVersion_ENABLED
					return &kmspb.CryptoKeyVersion{Name: v.name, State: kmspb.CryptoKeyVersion_PENDING_IMPORT}, nil
				}
				return &kmspb.CryptoKeyVersion{Name: v.name, State: v.state}, nil
			}
		}
	}
	return nil, status.Error(codes.NotFound, "no such version")
}

func (f *fakeKMS) AsymmetricSign(_ context.Context, r *kmspb.AsymmetricSignRequest) (*kmspb.AsymmetricSignResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.signErr != nil {
		return nil, f.signErr
	}
	for _, vs := range f.keys {
		for _, v := range vs {
			if v.name != r.Name {
				continue
			}
			if v.state != kmspb.CryptoKeyVersion_ENABLED {
				return nil, status.Error(codes.FailedPrecondition, "version not enabled")
			}
			d := r.GetDigest().GetSha256()
			if len(d) != sha256.Size {
				return nil, status.Error(codes.InvalidArgument, "need sha256 digest")
			}
			if r.DigestCrc32C == nil || r.DigestCrc32C.Value != int64(crc32.Checksum(d, crc32.MakeTable(crc32.Castagnoli))) {
				return nil, status.Error(codes.InvalidArgument, "digest crc mismatch")
			}
			sig, err := rsa.SignPKCS1v15(rand.Reader, v.key, crypto.SHA256, d)
			if err != nil {
				return nil, status.Error(codes.Internal, err.Error())
			}
			return &kmspb.AsymmetricSignResponse{
				Signature:            sig,
				VerifiedDigestCrc32C: true,
				SignatureCrc32C:      wrapperspb.Int64(int64(crc32.Checksum(sig, crc32.MakeTable(crc32.Castagnoli)))),
			}, nil
		}
	}
	return nil, status.Error(codes.NotFound, "no such version")
}

func (f *fakeKMS) CreateImportJob(_ context.Context, r *kmspb.CreateImportJobRequest) (*kmspb.ImportJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.jobRequests = append(f.jobRequests, r)
	priv, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	name := r.Parent + "/importJobs/" + r.ImportJobId
	j := &kmspb.ImportJob{
		Name: name, ImportMethod: r.ImportJob.ImportMethod, ProtectionLevel: r.ImportJob.ProtectionLevel,
		State:     kmspb.ImportJob_PENDING_GENERATION,
		PublicKey: &kmspb.ImportJob_WrappingPublicKey{Pem: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))},
	}
	f.jobs[name] = &fakeJob{job: j, priv: priv}
	return &kmspb.ImportJob{Name: name, ImportMethod: j.ImportMethod, State: j.State}, nil
}

func (f *fakeKMS) GetImportJob(_ context.Context, r *kmspb.GetImportJobRequest) (*kmspb.ImportJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[r.Name]
	if !ok {
		return nil, status.Error(codes.NotFound, "no such job")
	}
	j.getCalls++
	if j.getCalls <= f.pendingGets {
		return &kmspb.ImportJob{Name: j.job.Name, State: kmspb.ImportJob_PENDING_GENERATION}, nil
	}
	j.job.State = kmspb.ImportJob_ACTIVE
	return j.job, nil
}

func (f *fakeKMS) ImportCryptoKeyVersion(_ context.Context, r *kmspb.ImportCryptoKeyVersionRequest) (*kmspb.CryptoKeyVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imports = append(f.imports, r)
	vs, ok := f.keys[r.Parent]
	if !ok {
		return nil, status.Error(codes.NotFound, "no such key")
	}
	if r.Algorithm != kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256 {
		return nil, status.Error(codes.InvalidArgument, "wrong algorithm")
	}
	j, ok := f.jobs[r.ImportJob]
	if !ok || j.job.State != kmspb.ImportJob_ACTIVE {
		return nil, status.Error(codes.FailedPrecondition, "import job not active")
	}
	wrapped := r.GetWrappedKey()
	if len(wrapped) <= 384 {
		return nil, status.Error(codes.InvalidArgument, "wrapped key too short")
	}
	aesKey, err := rsa.DecryptOAEP(sha256.New(), nil, j.priv, wrapped[:384], nil)
	if err != nil || len(aesKey) != 32 {
		return nil, status.Error(codes.InvalidArgument, "cannot unwrap ephemeral key")
	}
	der, err := kwp.Unwrap(aesKey, wrapped[384:])
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "cannot unwrap key material: "+err.Error())
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "not pkcs8")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() != 2048 {
		return nil, status.Error(codes.InvalidArgument, "need rsa 2048")
	}
	if f.failImport {
		v := &fakeVersion{name: fmt.Sprintf("%s/cryptoKeyVersions/%d", r.Parent, len(vs)+1), state: kmspb.CryptoKeyVersion_IMPORT_FAILED}
		f.keys[r.Parent] = append(vs, v)
		return &kmspb.CryptoKeyVersion{Name: v.name, State: v.state}, nil
	}
	v := &fakeVersion{name: fmt.Sprintf("%s/cryptoKeyVersions/%d", r.Parent, len(vs)+1), state: kmspb.CryptoKeyVersion_PENDING_IMPORT, key: key}
	f.keys[r.Parent] = append(vs, v)
	return &kmspb.CryptoKeyVersion{Name: v.name, State: kmspb.CryptoKeyVersion_PENDING_IMPORT}, nil
}
