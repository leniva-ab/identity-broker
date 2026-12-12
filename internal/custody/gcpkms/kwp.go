package gcpkms

import (
	"crypto/aes"
	"encoding/binary"
	"errors"
)

// kwpIV is the RFC 5649 alternative initial value prefix.
var kwpIV = [4]byte{0xA6, 0x59, 0x59, 0xA6}

// kwpWrap is AES Key Wrap with Padding (RFC 5649); Cloud KMS import needs it because the
// PKCS#8 key is not a multiple of 8 bytes.
func kwpWrap(kek, plaintext []byte) ([]byte, error) {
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
	copy(a[:4], kwpIV[:])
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
