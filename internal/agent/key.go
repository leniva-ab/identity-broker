package agent

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"

	"github.com/leniva-ab/identity-broker/internal/core"
)

var errKey = errors.New("private key is not RSA 2048")

// pemToPKCS8 accepts a PKCS#1 or PKCS#8 RSA 2048 key and returns PKCS#8 DER the caller must wipe.
func pemToPKCS8(in []byte) ([]byte, error) {
	block, _ := pem.Decode(in)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	defer clear(block.Bytes)
	var key *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid PKCS#1 key")
		}
		key = k
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, errors.New("invalid PKCS#8 key")
		}
		k, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, errKey
		}
		key = k
	default:
		return nil, errors.New("unsupported PEM type")
	}
	if key.N.BitLen() != 2048 {
		return nil, errKey
	}
	return x509.MarshalPKCS8PrivateKey(key)
}

// localSigner signs an App JWT with an uploaded key, held in memory only, so core.BuildAppJWT
// serves both the custody and the upload path.
type localSigner struct{ key *rsa.PrivateKey }

var _ core.KeyCustody = localSigner{}

func (s localSigner) SignPKCS1v15SHA256(_ context.Context, _ string, digest [32]byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, s.key, crypto.SHA256, digest[:])
}

func (localSigner) Import(context.Context, string, []byte) error {
	return errors.New("local signer cannot import")
}

func (localSigner) Describe(context.Context, string) (core.KeyState, error) {
	return core.KeyMissing, errors.New("local signer cannot describe")
}
