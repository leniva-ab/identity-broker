// Package gcpkms is a core.KeyCustody on Cloud KMS.
//
// The signing key is an RSA 2048 key imported into an import-only crypto key, so the
// private key never leaves KMS after Import.
package gcpkms

import (
	"context"
	"crypto/aes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"regexp"
	"strings"
	"sync"
	"time"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/gcpx"
	"github.com/leniva-ab/identity-broker/internal/kwp"
	"google.golang.org/api/iterator"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	defaultPollInterval  = 500 * time.Millisecond
	defaultImportTimeout = 2 * time.Minute
	// wrappedRSALen is the RSA-OAEP block of RSA_OAEP_3072_SHA256_AES_256: 3072 bits.
	wrappedRSALen = 384
)

// Custody implements core.KeyCustody. keyRing is "projects/P/locations/L/keyRings/R" and a
// keyRef names a crypto key in it.
type Custody struct {
	client        *kms.KeyManagementClient
	keyRing       string
	protection    kmspb.ProtectionLevel
	pollInterval  time.Duration
	importTimeout time.Duration
	now           func() time.Time

	mu    sync.Mutex
	cache map[string]cachedVersion
}

// cachedVersion is the resolved ENABLED version of a key; it spares a list call per signature.
type cachedVersion struct {
	name    string
	expires time.Time
}

// versionTTL bounds how long a resolved version name is trusted.
const versionTTL = 5 * time.Minute

var _ core.KeyCustody = (*Custody)(nil)

// Option configures a Custody.
type Option func(*Custody)

// WithProtectionLevel sets the import job protection level; the default is SOFTWARE.
func WithProtectionLevel(p kmspb.ProtectionLevel) Option {
	return func(c *Custody) { c.protection = p }
}

// WithClock sets the time source of the version cache.
func WithClock(now func() time.Time) Option { return func(c *Custody) { c.now = now } }

// WithPollInterval sets how often Import polls an import job or a key version.
func WithPollInterval(d time.Duration) Option { return func(c *Custody) { c.pollInterval = d } }

// WithImportTimeout bounds how long Import waits for the import job and the new version.
func WithImportTimeout(d time.Duration) Option { return func(c *Custody) { c.importTimeout = d } }

// New creates a Custody with a default KMS client.
func New(ctx context.Context, keyRing string, opts ...Option) (*Custody, error) {
	c, err := kms.NewKeyManagementClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("kms client: %w", err)
	}
	return NewWithClient(c, keyRing, opts...), nil
}

// NewWithClient wraps an existing client, for tests and custom endpoints.
func NewWithClient(c *kms.KeyManagementClient, keyRing string, opts ...Option) *Custody {
	k := &Custody{
		client: c, keyRing: strings.TrimRight(keyRing, "/"),
		protection:   kmspb.ProtectionLevel_SOFTWARE,
		pollInterval: defaultPollInterval, importTimeout: defaultImportTimeout,
		now: time.Now, cache: map[string]cachedVersion{},
	}
	for _, o := range opts {
		o(k)
	}
	return k
}

// Close releases the KMS client.
func (k *Custody) Close() error { return k.client.Close() }

var crcTable = crc32.MakeTable(crc32.Castagnoli)

var absKeyRe = regexp.MustCompile(`^(projects/[A-Za-z0-9_.:-]+/locations/[A-Za-z0-9_-]+/keyRings/[A-Za-z0-9_-]+)/cryptoKeys/[A-Za-z0-9_-]+$`)

// keyName resolves keyRef to a crypto key name and the key ring that holds it. A reference
// containing "/" is an absolute key name in the owner's ring; a bare name lives in k.keyRing.
func (k *Custody) keyName(keyRef string) (name, ring string, err error) {
	if strings.Contains(keyRef, "/") {
		m := absKeyRe.FindStringSubmatch(keyRef)
		if m == nil {
			return "", "", fmt.Errorf("invalid key ref %q", keyRef)
		}
		return keyRef, m[1], nil
	}
	if keyRef == "" || keyRef == "." || keyRef == ".." || strings.ContainsAny(keyRef, "/ ") {
		return "", "", fmt.Errorf("invalid key ref %q", keyRef)
	}
	return k.keyRing + "/cryptoKeys/" + keyRef, k.keyRing, nil
}

// versions lists the versions of a key; exists is false when the key itself is missing.
func (k *Custody) versions(ctx context.Context, name string) (vs []*kmspb.CryptoKeyVersion, exists bool, err error) {
	it := k.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{Parent: name})
	for {
		v, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return vs, true, nil
		}
		if err != nil {
			if isCode(err, codes.NotFound) {
				return nil, false, nil
			}
			return nil, false, err
		}
		vs = append(vs, v)
	}
}

func isCode(err error, c codes.Code) bool { return gcpx.Is(err, c) }

func enabled(vs []*kmspb.CryptoKeyVersion) []*kmspb.CryptoKeyVersion {
	var out []*kmspb.CryptoKeyVersion
	for _, v := range vs {
		if v.State == kmspb.CryptoKeyVersion_ENABLED {
			out = append(out, v)
		}
	}
	return out
}

func (k *Custody) Describe(ctx context.Context, keyRef string) (core.KeyState, error) {
	name, _, err := k.keyName(keyRef)
	if err != nil {
		return core.KeyMissing, err
	}
	vs, exists, err := k.versions(ctx, name)
	if err != nil {
		return core.KeyMissing, gcpx.Wrap("kms describe", err)
	}
	if !exists {
		return core.KeyMissing, nil
	}
	if len(enabled(vs)) == 0 {
		return core.KeyEmpty, nil
	}
	return core.KeyEnabled, nil
}

// resolve returns the single ENABLED version of the key, from the cache while it is fresh.
func (k *Custody) resolve(ctx context.Context, keyRef, name string) (string, error) {
	k.mu.Lock()
	c, ok := k.cache[keyRef]
	k.mu.Unlock()
	if ok && k.now().Before(c.expires) {
		return c.name, nil
	}
	vs, exists, err := k.versions(ctx, name)
	if err != nil {
		return "", gcpx.Wrap("kms list versions", err)
	}
	if !exists {
		return "", fmt.Errorf("key %q: not found", keyRef)
	}
	en := enabled(vs)
	if len(en) != 1 {
		return "", fmt.Errorf("key %q: want exactly one enabled version, have %d", keyRef, len(en))
	}
	k.mu.Lock()
	k.cache[keyRef] = cachedVersion{name: en[0].Name, expires: k.now().Add(versionTTL)}
	k.mu.Unlock()
	return en[0].Name, nil
}

func (k *Custody) forget(keyRef string) {
	k.mu.Lock()
	delete(k.cache, keyRef)
	k.mu.Unlock()
}

func (k *Custody) SignPKCS1v15SHA256(ctx context.Context, keyRef string, digest [32]byte) ([]byte, error) {
	name, _, err := k.keyName(keyRef)
	if err != nil {
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		ver, err := k.resolve(ctx, keyRef, name)
		if err != nil {
			return nil, err
		}
		resp, err := k.client.AsymmetricSign(ctx, &kmspb.AsymmetricSignRequest{
			Name:         ver,
			Digest:       &kmspb.Digest{Digest: &kmspb.Digest_Sha256{Sha256: digest[:]}},
			DigestCrc32C: wrapperspb.Int64(int64(crc32.Checksum(digest[:], crcTable))),
		})
		if err != nil {
			// A rotated or disabled version: re-resolve once before giving up.
			if attempt == 0 && (isCode(err, codes.FailedPrecondition) || isCode(err, codes.NotFound)) {
				k.forget(keyRef)
				continue
			}
			return nil, gcpx.Wrap("kms sign", err)
		}
		if !resp.VerifiedDigestCrc32C {
			return nil, errors.New("kms sign: digest was corrupted in transit")
		}
		if resp.SignatureCrc32C == nil || resp.SignatureCrc32C.Value != int64(crc32.Checksum(resp.Signature, crcTable)) {
			return nil, errors.New("kms sign: signature was corrupted in transit")
		}
		return resp.Signature, nil
	}
}

// Import wraps pkcs8DER for a fresh import job and imports it as the first version of an
// empty key. It fails if the key is missing or already has an enabled version.
func (k *Custody) Import(ctx context.Context, keyRef string, pkcs8DER []byte) error {
	name, ring, err := k.keyName(keyRef)
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8DER)
	if err != nil {
		return fmt.Errorf("parse pkcs8: %w", err)
	}
	if rk, ok := parsed.(*rsa.PrivateKey); !ok || rk.N.BitLen() != 2048 {
		return errors.New("key must be RSA 2048")
	}
	state, err := k.Describe(ctx, keyRef)
	if err != nil {
		return err
	}
	switch state {
	case core.KeyMissing:
		return fmt.Errorf("key %q: no such slot", keyRef)
	case core.KeyEnabled:
		return fmt.Errorf("key %q: already enabled", keyRef)
	}

	k.forget(keyRef)
	ctx, cancel := context.WithTimeout(ctx, k.importTimeout)
	defer cancel()

	var idRand [6]byte
	if _, err := rand.Read(idRand[:]); err != nil {
		return err
	}
	jobID := fmt.Sprintf("ibroker-%d-%s", time.Now().Unix(), hex.EncodeToString(idRand[:]))
	job, err := k.client.CreateImportJob(ctx, &kmspb.CreateImportJobRequest{
		Parent:      ring,
		ImportJobId: jobID,
		ImportJob: &kmspb.ImportJob{
			ImportMethod:    kmspb.ImportJob_RSA_OAEP_3072_SHA256_AES_256,
			ProtectionLevel: k.protection,
		},
	})
	if err != nil {
		return gcpx.Wrap("kms create import job", err)
	}
	job, err = k.waitJobActive(ctx, job)
	if err != nil {
		return err
	}
	wrapped, err := wrapForImport(job.GetPublicKey().GetPem(), pkcs8DER)
	if err != nil {
		return err
	}
	ver, err := k.client.ImportCryptoKeyVersion(ctx, &kmspb.ImportCryptoKeyVersionRequest{
		Parent:     name,
		Algorithm:  kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
		ImportJob:  job.Name,
		WrappedKey: wrapped,
	})
	if err != nil {
		return gcpx.Wrap("kms import key version", err)
	}
	return k.waitVersionEnabled(ctx, ver)
}

func (k *Custody) waitJobActive(ctx context.Context, job *kmspb.ImportJob) (*kmspb.ImportJob, error) {
	t := time.NewTicker(k.pollInterval)
	defer t.Stop()
	for {
		switch job.State {
		case kmspb.ImportJob_ACTIVE:
			return job, nil
		case kmspb.ImportJob_PENDING_GENERATION, kmspb.ImportJob_IMPORT_JOB_STATE_UNSPECIFIED:
		default:
			return nil, fmt.Errorf("kms import job %s is %s", job.Name, job.State)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("kms import job %s not active: %w", job.Name, ctx.Err())
		case <-t.C:
		}
		next, err := k.client.GetImportJob(ctx, &kmspb.GetImportJobRequest{Name: job.Name})
		if err != nil {
			return nil, gcpx.Wrap("kms get import job", err)
		}
		job = next
	}
}

func (k *Custody) waitVersionEnabled(ctx context.Context, v *kmspb.CryptoKeyVersion) error {
	t := time.NewTicker(k.pollInterval)
	defer t.Stop()
	for {
		switch v.State {
		case kmspb.CryptoKeyVersion_ENABLED:
			return nil
		case kmspb.CryptoKeyVersion_PENDING_IMPORT:
		default:
			return fmt.Errorf("kms key version %s is %s", v.Name, v.State)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("kms key version %s not enabled: %w", v.Name, ctx.Err())
		case <-t.C:
		}
		next, err := k.client.GetCryptoKeyVersion(ctx, &kmspb.GetCryptoKeyVersionRequest{Name: v.Name})
		if err != nil {
			return gcpx.Wrap("kms get key version", err)
		}
		v = next
	}
}

// wrapForImport builds the RSA_OAEP_3072_SHA256_AES_256 payload: an ephemeral AES-256 key
// wrapped with the job's RSA key (OAEP, SHA-256), followed by the target key wrapped with
// that AES key (AES-KWP).
func wrapForImport(jobPEM string, pkcs8DER []byte) ([]byte, error) {
	blk, _ := pem.Decode([]byte(jobPEM))
	if blk == nil {
		return nil, errors.New("import job public key is not PEM")
	}
	pubAny, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("import job public key: %w", err)
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != 3072 {
		return nil, errors.New("import job public key must be RSA 3072")
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return nil, err
	}
	if _, err := aes.NewCipher(aesKey); err != nil {
		return nil, err
	}
	wrappedAES, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
	if err != nil {
		return nil, fmt.Errorf("wrap ephemeral key: %w", err)
	}
	if len(wrappedAES) != wrappedRSALen {
		return nil, fmt.Errorf("unexpected wrapped key length %d", len(wrappedAES))
	}
	wrappedKey, err := kwp.Wrap(aesKey, pkcs8DER)
	if err != nil {
		return nil, fmt.Errorf("wrap key material: %w", err)
	}
	return append(wrappedAES, wrappedKey...), nil
}
