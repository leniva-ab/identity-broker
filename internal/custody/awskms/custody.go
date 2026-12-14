// Package awskms is a core.KeyCustody on AWS KMS.
//
// The signing key is an RSA 2048 key with Origin EXTERNAL, created and aliased by the
// operator's infrastructure code. The private key never leaves KMS after Import.
package awskms

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/leniva-ab/identity-broker/internal/awsx"
	"github.com/leniva-ab/identity-broker/internal/core"
	"github.com/leniva-ab/identity-broker/internal/kwp"
)

// Custody implements core.KeyCustody. A keyRef names the alias alias/<keyRef>.
type Custody struct {
	client *kms.Client
}

var _ core.KeyCustody = (*Custody)(nil)

// New creates a Custody from an SDK config.
func New(cfg aws.Config) *Custody { return NewWithClient(kms.NewFromConfig(cfg)) }

// NewWithClient wraps an existing client.
func NewWithClient(c *kms.Client) *Custody { return &Custody{client: c} }

var absAliasRe = regexp.MustCompile(`^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:alias/[A-Za-z0-9_-]+$`)

// alias resolves keyRef to a key id KMS accepts: an alias ARN stays as is, a bare name becomes
// alias/<name> in the client's own account and region.
func alias(keyRef string) (string, error) {
	if strings.HasPrefix(keyRef, "arn:") {
		if !absAliasRe.MatchString(keyRef) {
			return "", fmt.Errorf("invalid key ref %q", keyRef)
		}
		return keyRef, nil
	}
	if keyRef == "" || strings.ContainsAny(keyRef, "/ :") || strings.HasPrefix(keyRef, ".") {
		return "", fmt.Errorf("invalid key ref %q", keyRef)
	}
	return "alias/" + keyRef, nil
}

func (k *Custody) describe(ctx context.Context, name string) (*types.KeyMetadata, error) {
	out, err := k.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(name)})
	if err != nil {
		return nil, err
	}
	if out.KeyMetadata == nil {
		return nil, errors.New("describe key: empty answer")
	}
	return out.KeyMetadata, nil
}

func (k *Custody) Describe(ctx context.Context, keyRef string) (core.KeyState, error) {
	name, err := alias(keyRef)
	if err != nil {
		return core.KeyMissing, err
	}
	md, err := k.describe(ctx, name)
	if awsx.Code(err) == "NotFoundException" {
		return core.KeyMissing, nil
	}
	if err != nil {
		return core.KeyMissing, awsx.Wrap("kms describe", err)
	}
	switch md.KeyState {
	case types.KeyStatePendingImport:
		return core.KeyEmpty, nil
	case types.KeyStateEnabled:
		return core.KeyEnabled, nil
	}
	return core.KeyMissing, fmt.Errorf("key %q is in state %s", keyRef, md.KeyState)
}

func (k *Custody) SignPKCS1v15SHA256(ctx context.Context, keyRef string, digest [32]byte) ([]byte, error) {
	name, err := alias(keyRef)
	if err != nil {
		return nil, err
	}
	out, err := k.client.Sign(ctx, &kms.SignInput{
		KeyId: aws.String(name), Message: digest[:], MessageType: types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
	})
	if err != nil {
		return nil, awsx.Wrap("kms sign", err)
	}
	return out.Signature, nil
}

// Import wraps pkcs8DER for the key's import parameters and imports it. It fails if the
// slot is missing or already holds key material.
func (k *Custody) Import(ctx context.Context, keyRef string, pkcs8DER []byte) error {
	name, err := alias(keyRef)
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
	md, err := k.describe(ctx, name)
	if awsx.Code(err) == "NotFoundException" {
		return fmt.Errorf("key %q: no such slot", keyRef)
	}
	if err != nil {
		return awsx.Wrap("kms describe", err)
	}
	if md.KeyState != types.KeyStatePendingImport {
		return fmt.Errorf("key %q: not empty (state %s)", keyRef, md.KeyState)
	}
	// GetParametersForImport takes a key id or ARN, not an alias.
	keyID := aws.ToString(md.KeyId)
	params, err := k.client.GetParametersForImport(ctx, &kms.GetParametersForImportInput{
		KeyId: &keyID, WrappingAlgorithm: types.AlgorithmSpecRsaAesKeyWrapSha256, WrappingKeySpec: types.WrappingKeySpecRsa4096,
	})
	if err != nil {
		return awsx.Wrap("kms get parameters for import", err)
	}
	material, err := wrapForImport(params.PublicKey, pkcs8DER)
	if err != nil {
		return err
	}
	_, err = k.client.ImportKeyMaterial(ctx, &kms.ImportKeyMaterialInput{
		KeyId: &keyID, ImportToken: params.ImportToken, EncryptedKeyMaterial: material,
		ExpirationModel: types.ExpirationModelTypeKeyMaterialDoesNotExpire,
	})
	return awsx.Wrap("kms import key material", err)
}

// wrapForImport builds the RSA_AES_KEY_WRAP_SHA_256 payload: an ephemeral AES-256 key
// wrapped with the import RSA key (OAEP, SHA-256), followed by the target key wrapped
// with that AES key (AES-KWP).
func wrapForImport(spkiDER, pkcs8DER []byte) ([]byte, error) {
	pubAny, err := x509.ParsePKIXPublicKey(spkiDER)
	if err != nil {
		return nil, fmt.Errorf("import public key: %w", err)
	}
	pub, ok := pubAny.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != 4096 {
		return nil, errors.New("import public key must be RSA 4096")
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return nil, err
	}
	wrappedAES, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, aesKey, nil)
	if err != nil {
		return nil, fmt.Errorf("wrap ephemeral key: %w", err)
	}
	wrapped, err := kwp.Wrap(aesKey, pkcs8DER)
	if err != nil {
		return nil, fmt.Errorf("wrap key material: %w", err)
	}
	return append(wrappedAES, wrapped...), nil
}
