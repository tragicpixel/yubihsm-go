// Package cmac isolates the AES-CMAC primitives used by the SCP03 protocol.
package cmac

import (
	"crypto/aes"

	macsubtle "github.com/tink-crypto/tink-go/v2/mac/subtle"
	prfsubtle "github.com/tink-crypto/tink-go/v2/prf/subtle"
)

// Sum returns the full 16-byte AES-CMAC without an output prefix. Protocol
// callers retain the full chaining value and truncate only the transmitted tag.
func Sum(key, data []byte) ([]byte, error) {
	mac, err := macsubtle.NewAESCMAC(key, aes.BlockSize)
	if err != nil {
		return nil, err
	}
	return mac.ComputeMAC(data)
}

// PRF returns up to 16 bytes of AES-CMAC for SCP03 key and cryptogram derivation.
func PRF(key, data []byte, outputLength uint32) ([]byte, error) {
	prf, err := prfsubtle.NewAESCMACPRF(key)
	if err != nil {
		return nil, err
	}
	return prf.ComputePRF(data, outputLength)
}
