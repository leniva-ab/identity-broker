//go:build emulator

package awskms_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/leniva-ab/identity-broker/internal/awsx/emutest"
	"github.com/leniva-ab/identity-broker/internal/kwp"
)

// TestSP3KMSImportSign is spike SP-3: can the emulator import externally generated RSA
// key material into a KMS key and sign a digest with it? Results go to test/spikes/SP-3.md.
func TestSP3KMSImportSign(t *testing.T) {
	ctx := context.Background()
	c := kms.NewFromConfig(emutest.Config(t))

	key, err := c.CreateKey(ctx, &kms.CreateKeyInput{
		Origin: types.OriginTypeExternal, KeySpec: types.KeySpecRsa2048, KeyUsage: types.KeyUsageTypeSignVerify,
	})
	if err != nil {
		t.Fatalf("CreateKey: %v", err)
	}
	keyID := *key.KeyMetadata.KeyId
	t.Logf("CreateKey: state=%s origin=%s spec=%s", key.KeyMetadata.KeyState, key.KeyMetadata.Origin, key.KeyMetadata.KeySpec)
	if key.KeyMetadata.KeyState != types.KeyStatePendingImport {
		t.Fatalf("new EXTERNAL key state = %s, want PendingImport", key.KeyMetadata.KeyState)
	}

	params, err := c.GetParametersForImport(ctx, &kms.GetParametersForImportInput{
		KeyId: &keyID, WrappingAlgorithm: types.AlgorithmSpecRsaAesKeyWrapSha256, WrappingKeySpec: types.WrappingKeySpecRsa4096,
	})
	if err != nil {
		t.Fatalf("GetParametersForImport: %v", err)
	}
	t.Logf("GetParametersForImport: token=%dB publicKey=%dB validTo=%v", len(params.ImportToken), len(params.PublicKey), params.ParametersValidTo)
	pubAny, err := x509.ParsePKIXPublicKey(params.PublicKey)
	if err != nil {
		t.Fatalf("wrapping public key: %v", err)
	}
	wrapPub := pubAny.(*rsa.PublicKey)
	t.Logf("wrapping key bits=%d", wrapPub.N.BitLen())

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		t.Fatal(err)
	}
	wrappedAES, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, wrapPub, aesKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	wrappedKey, err := kwp.Wrap(aesKey, der)
	if err != nil {
		t.Fatal(err)
	}
	material := append(wrappedAES, wrappedKey...)

	if _, err := c.ImportKeyMaterial(ctx, &kms.ImportKeyMaterialInput{
		KeyId: &keyID, ImportToken: params.ImportToken, EncryptedKeyMaterial: material,
		ExpirationModel: types.ExpirationModelTypeKeyMaterialDoesNotExpire,
	}); err != nil {
		t.Fatalf("ImportKeyMaterial: %v", err)
	}
	t.Log("ImportKeyMaterial: ok")

	desc, err := c.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &keyID})
	if err != nil {
		t.Fatalf("DescribeKey: %v", err)
	}
	t.Logf("DescribeKey after import: state=%s", desc.KeyMetadata.KeyState)
	if desc.KeyMetadata.KeyState != types.KeyStateEnabled {
		t.Fatalf("state after import = %s, want Enabled", desc.KeyMetadata.KeyState)
	}

	digest := sha256.Sum256([]byte(fmt.Sprintf("sp3-%d", time.Now().UnixNano())))
	sig, err := c.Sign(ctx, &kms.SignInput{
		KeyId: &keyID, Message: digest[:], MessageType: types.MessageTypeDigest,
		SigningAlgorithm: types.SigningAlgorithmSpecRsassaPkcs1V15Sha256,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	t.Logf("Sign: signature=%dB alg=%s", len(sig.Signature), sig.SigningAlgorithm)
	if err := rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest[:], sig.Signature); err != nil {
		t.Fatalf("signature does not verify with the imported key: %v", err)
	}
	t.Log("verify with crypto/rsa: ok")
}
