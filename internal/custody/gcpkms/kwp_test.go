package gcpkms

import (
	"bytes"
	"crypto/aes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// kwpUnwrap is the RFC 5649 inverse, used by tests and the fake KMS server.
func kwpUnwrap(kek, wrapped []byte) ([]byte, error) {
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
	if !bytes.Equal(a[:4], kwpIV[:]) {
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

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKWPWrapRFC5649Vectors(t *testing.T) {
	kek := mustHex(t, "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
	cases := []struct{ name, key, want string }{
		{"20 octets", "c37b7e6492584340bed12207808941155068f738", "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"},
		{"7 octets", "466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := kwpWrap(kek, mustHex(t, c.key))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != c.want {
				t.Fatalf("wrap=%x, want %s", got, c.want)
			}
			back, err := kwpUnwrap(kek, got)
			if err != nil || hex.EncodeToString(back) != c.key {
				t.Fatalf("unwrap=%x err=%v", back, err)
			}
		})
	}
}

func TestKWPRoundTripAndTamper(t *testing.T) {
	kek := make([]byte, 32)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 7, 8, 9, 16, 1218} {
		pt := make([]byte, n)
		if _, err := rand.Read(pt); err != nil {
			t.Fatal(err)
		}
		w, err := kwpWrap(kek, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := kwpUnwrap(kek, w)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: roundtrip failed: %v", n, err)
		}
		w[len(w)-1] ^= 1
		if _, err := kwpUnwrap(kek, w); err == nil {
			t.Fatalf("n=%d: tampered ciphertext accepted", n)
		}
	}
	if _, err := kwpWrap(kek, nil); err == nil {
		t.Fatal("empty plaintext must fail")
	}
	if _, err := kwpWrap([]byte("short"), []byte("x")); err == nil {
		t.Fatal("bad KEK size must fail")
	}
}
