package cmac

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

func vectorHex(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestNISTKnownAnswers(t *testing.T) {
	// NIST CMAC-AES128 examples 1-4 cover empty, complete, partial, and
	// multiple-block inputs. Expected tags are independent of the provider:
	// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf
	key := vectorHex(t, "2b7e151628aed2a6abf7158809cf4f3c")
	for _, vector := range []struct {
		name, message, tag string
	}{
		{"empty", "", "bb1d6929e95937287fa37d129b756746"},
		{"one block", "6bc1bee22e409f96e93d7e117393172a", "070a16b46b4d4144f79bdd9dd04a287c"},
		{"partial block", "6bc1bee22e409f96e93d7e117393172aae2d8a57", "7d85449ea6ea19c823a7bf78837dfade"},
		{"four blocks", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710", "51f0bebf7e3b9d92fc49741779363cfe"},
	} {
		t.Run(vector.name, func(t *testing.T) {
			input, want := vectorHex(t, vector.message), vectorHex(t, vector.tag)
			if got, err := Sum(key, input); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("CMAC = %x, %v; want %x", got, err, want)
			}
			// SCP03 uses both full-length session keys and eight-byte cryptograms.
			for _, length := range []uint32{8, 16} {
				if got, err := PRF(key, input, length); err != nil || !bytes.Equal(got, want[:length]) {
					t.Errorf("PRF(%d) = %x, %v; want %x", length, got, err, want[:length])
				}
			}
		})
	}
}

func TestInvalidKeys(t *testing.T) {
	for _, length := range []int{0, 15, 17, 23, 25, 31, 33} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			key := make([]byte, length)
			if got, err := Sum(key, nil); err == nil || got != nil {
				t.Errorf("CMAC with invalid key = %x, %v; want nil, error", got, err)
			}
			if got, err := PRF(key, nil, 16); err == nil || got != nil {
				t.Errorf("PRF with invalid key = %x, %v; want nil, error", got, err)
			}
		})
	}
}

func TestPRFRejectsOversizedOutput(t *testing.T) {
	for _, length := range []uint32{17, 256, ^uint32(0)} {
		if got, err := PRF(make([]byte, 16), nil, length); err == nil || got != nil {
			t.Errorf("PRF(%d) = %x, %v; want nil, error", length, got, err)
		}
	}
}
