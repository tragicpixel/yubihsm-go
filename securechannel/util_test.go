package securechannel

import (
	"bytes"
	"crypto/aes"
	"testing"
)

func TestUnpadRejectsMalformedPadding(t *testing.T) {
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"partial block", []byte{0x80}},
		{"missing marker", make([]byte, aes.BlockSize)},
		{"missing padding", bytes.Repeat([]byte{1}, aes.BlockSize)},
		{"nonzero after marker", append([]byte{0x80, 1}, make([]byte, aes.BlockSize-2)...)},
		{"marker before final block", append(pad(nil), make([]byte, aes.BlockSize)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := unpad(tc.data); err == nil {
				t.Fatalf("accepted invalid padding: %x", tc.data)
			}
		})
	}
}

func TestPaddingRoundTrip(t *testing.T) {
	for length := 0; length < 3*aes.BlockSize; length++ {
		data := bytes.Repeat([]byte{0, 0x80, 1}, length)
		data = data[:length]
		padded := pad(data)
		if len(padded)%aes.BlockSize != 0 || len(padded) <= len(data) || len(padded) > len(data)+aes.BlockSize {
			t.Fatalf("invalid padded length for input length %d", length)
		}
		got, err := unpad(padded)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("round trip length %d: %x, %v", length, got, err)
		}
	}
}

func FuzzUnpad(f *testing.F) {
	for _, data := range [][]byte{nil, {0x80}, make([]byte, 16), pad(nil), pad([]byte{0x80, 0, 0})} {
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := unpad(data)
		if err == nil && !bytes.Equal(pad(got), data) {
			t.Fatal("accepted padding is not canonical SCP03 padding")
		}
	})
}
