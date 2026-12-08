package authkey

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"fmt"
)

type (
	// AuthKey is a key to authenticate with the HSM
	AuthKey []byte
)

const (
	authKeyLength     = 32
	authKeyIterations = 10000
	yubicoSeed        = "Yubico"
)

// NewFromPassword derives an AuthKey using Yubico's fixed PBKDF2 parameters.
// It panics if the runtime's cryptographic policy rejects those parameters,
// including the six-byte salt in FIPS 140-only mode. Use DeriveFromPassword
// when policy errors must be returned to the caller.
func NewFromPassword(password string) AuthKey {
	key, err := DeriveFromPassword(password)
	if err != nil {
		panic(err)
	}
	return key
}

// DeriveFromPassword derives an AuthKey compatible with Yubico's password
// authentication. The salt and iteration count are protocol conventions and
// cannot be changed without changing the authentication key on the device.
func DeriveFromPassword(password string) (AuthKey, error) {
	key, err := pbkdf2.Key(sha256.New, password, []byte(yubicoSeed), authKeyIterations, authKeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive YubiHSM authentication key: %w", err)
	}
	return AuthKey(key), nil
}

// GetEncKey returns the EncryptionKey part of the AuthKey
func (k AuthKey) GetEncKey() []byte {
	return k[:authKeyLength/2]
}

// GetMacKey returns the MACKey part of the AuthKey
func (k AuthKey) GetMacKey() []byte {
	return k[authKeyLength/2:]
}
