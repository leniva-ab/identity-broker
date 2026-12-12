package kwp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"testing"
)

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
			got, err := Wrap(kek, mustHex(t, c.key))
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != c.want {
				t.Fatalf("wrap=%x, want %s", got, c.want)
			}
			back, err := Unwrap(kek, got)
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
		w, err := Wrap(kek, pt)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Unwrap(kek, w)
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("n=%d: roundtrip failed: %v", n, err)
		}
		w[len(w)-1] ^= 1
		if _, err := Unwrap(kek, w); err == nil {
			t.Fatalf("n=%d: tampered ciphertext accepted", n)
		}
	}
	if _, err := Wrap(kek, nil); err == nil {
		t.Fatal("empty plaintext must fail")
	}
	if _, err := Wrap([]byte("short"), []byte("x")); err == nil {
		t.Fatal("bad KEK size must fail")
	}
}
