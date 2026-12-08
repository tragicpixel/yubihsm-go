package securechannel

import (
	"crypto/aes"
	"errors"
)

// pad adds a padding to src until using the mechanism specified in SCP03 until it has a len that is a multiple of
// aes.BlockSize and returns the result
func pad(src []byte) []byte {
	padding := aes.BlockSize - len(src)%aes.BlockSize
	padded := make([]byte, len(src)+padding)
	copy(padded, src)
	padded[len(src)] = 0x80
	return padded
}

// unpad removes the padding from src using the mechanism specified in SCP03 and returns the result
func unpad(src []byte) ([]byte, error) {
	if len(src) == 0 || len(src)%aes.BlockSize != 0 {
		return nil, errors.New("invalid padded response length")
	}
	// SCP03 always appends 0x80 followed by zeroes within the final block.
	for i := len(src) - 1; i >= len(src)-aes.BlockSize; i-- {
		if src[i] == 0x00 {
			continue
		}
		if src[i] == 0x80 {
			return src[:i], nil
		}
		return nil, errors.New("invalid response padding")
	}
	return nil, errors.New("invalid response padding")
}
