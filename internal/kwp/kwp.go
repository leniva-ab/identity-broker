// Package kwp is AES Key Wrap with Padding (RFC 5649), the key wrapping both KMS import flows need.
package kwp

import (
	"bytes"
	"crypto/aes"
	"encoding/binary"
	"errors"
)

// iv is the RFC 5649 alternative initial value prefix.
var iv = [4]byte{0xA6, 0x59, 0x59, 0xA6}

// Wrap is AES-KWP; the PKCS#8 key is not a multiple of 8 bytes, so plain AES-KW does not fit.
func Wrap(kek, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(plaintext) == 0 {
		return nil, errors.New("kwp: empty plaintext")
	}
	padded := make([]byte, (len(plaintext)+7)/8*8)
	copy(padded, plaintext)
	var a [8]byte
	copy(a[:4], iv[:])
	binary.BigEndian.PutUint32(a[4:], uint32(len(plaintext)))

	if len(padded) == 8 {
		var in, out [16]byte
		copy(in[:8], a[:])
		copy(in[8:], padded)
		block.Encrypt(out[:], in[:])
		return out[:], nil
	}
	n := len(padded) / 8
	r := make([][]byte, n)
	for i := range r {
		r[i] = append([]byte(nil), padded[8*i:8*(i+1)]...)
	}
	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {
			var in, out [16]byte
			copy(in[:8], a[:])
			copy(in[8:], r[i-1])
			block.Encrypt(out[:], in[:])
			t := uint64(n*j + i)
			binary.BigEndian.PutUint64(a[:], binary.BigEndian.Uint64(out[:8])^t)
			copy(r[i-1], out[8:])
		}
	}
	res := append([]byte(nil), a[:]...)
	for _, b := range r {
		res = append(res, b...)
	}
	return res, nil
}

// Unwrap is the RFC 5649 inverse. Production code only wraps; tests of the KMS adapters unwrap.
func Unwrap(kek, wrapped []byte) ([]byte, error) {
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < 16 || len(wrapped)%8 != 0 {
		return nil, errors.New("kwp: bad wrapped length")
	}
	var a [8]byte
	var r [][]byte
	if len(wrapped) == 16 {
		var b [16]byte
		block.Decrypt(b[:], wrapped)
		copy(a[:], b[:8])
		r = [][]byte{append([]byte(nil), b[8:]...)}
	} else {
		n := len(wrapped)/8 - 1
		copy(a[:], wrapped[:8])
		for i := 0; i < n; i++ {
			r = append(r, append([]byte(nil), wrapped[8*(i+1):8*(i+2)]...))
		}
		for j := 5; j >= 0; j-- {
			for i := n; i >= 1; i-- {
				t := uint64(n*j + i)
				var in [16]byte
				binary.BigEndian.PutUint64(in[:8], binary.BigEndian.Uint64(a[:])^t)
				copy(in[8:], r[i-1])
				var out [16]byte
				block.Decrypt(out[:], in[:])
				copy(a[:], out[:8])
				copy(r[i-1], out[8:])
			}
		}
	}
	if !bytes.Equal(a[:4], iv[:]) {
		return nil, errors.New("kwp: integrity check failed")
	}
	mli := int(binary.BigEndian.Uint32(a[4:]))
	padded := bytes.Join(r, nil)
	if mli > len(padded) || mli <= len(padded)-8 {
		return nil, errors.New("kwp: bad length indicator")
	}
	if !bytes.Equal(padded[mli:], make([]byte, len(padded)-mli)) {
		return nil, errors.New("kwp: bad padding")
	}
	return padded[:mli], nil
}
