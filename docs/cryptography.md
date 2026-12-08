# Cryptography notes

Reviewed December 8, 2026.

## Password derivation

The library uses Go's `crypto/pbkdf2` with SHA-256, the six bytes `Yubico` as salt,
10,000 iterations, and a 32-byte result. The first 16 bytes are the authentication
encryption key; the remaining 16 bytes are the authentication MAC key. These are
the existing [Yubico password derivation conventions](https://developers.yubico.com/python-yubihsm/API_Documentation/_modules/yubihsm/utils.html).
Changing them would derive different keys and break authentication to existing
devices.

`authkey.DeriveFromPassword` returns runtime-policy errors. The existing
`authkey.NewFromPassword` signature cannot return errors and panics if policy
rejects derivation. Session and password-command constructors use the checked
form. Tests verify rejection in `GODEBUG=fips140=only`, whose PBKDF2 salt-length
requirement is incompatible with this password convention. This library does
not change the convention or bypass Go's policy checks.

Password derivation no longer imports `golang.org/x/crypto`. That module remains
an indirect dependency of Tink's primitive packages; it does not replace the
standard-library PBKDF2 used here. Historical regression snapshots retain their
original PBKDF2 imports and use the compatible version selected by the current
module graph; see [regression testing](regression-testing.md).

## CMAC dependency decision

Production uses `github.com/tink-crypto/tink-go/v2 v2.9.0`, replacing
`github.com/enceve/crypto`. The small `internal/cmac` adapter is the only package
that imports Tink. It provides complete-message MAC and PRF operations rather
than exposing provider types or configuration through the library's public API.

The adapter uses Tink's public low-level
[`mac/subtle.NewAESCMAC`](https://github.com/tink-crypto/tink-go/blob/v2.9.0/mac/subtle/cmac.go)
and [`prf/subtle.NewAESCMACPRF`](https://github.com/tink-crypto/tink-go/blob/v2.9.0/prf/subtle/aes_cmac.go).
Both accept SCP03's 16-byte AES keys and return raw output without a Tink prefix.
The MAC operation requests a full 16-byte result, preserving the complete chain
value. The protocol code still truncates transmitted and verified tags to eight
bytes; it never requests an eight-byte tag from Tink's MAC constructor, which
requires at least ten. The PRF operation produces the existing 16-byte session
keys and eight-byte cryptograms from the unchanged SCP03 derivation inputs.

Tink offers published releases, an Apache-2.0 license, and a documented
[security-reporting process](https://github.com/tink-crypto/tink-go/security).
Its broader dependency graph is the tradeoff, including `golang.org/x/crypto`
through helpers in the imported primitive packages. The old CMAC dependency is
retained only in temporary historical regression snapshots whose archived source
still imports it. This migration is not a cryptographic audit or a complete
vulnerability scan, and does not establish physical-device interoperability.

## Independent test evidence

- PBKDF2 expected values were calculated with Python's OpenSSL-backed
  `hashlib.pbkdf2_hmac`, covering the default password, empty password, UTF-8,
  and an embedded NUL. Tests also verify the encryption/MAC split.
- AES-CMAC uses four published [NIST AES-CMAC examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf),
  covering empty, complete-block, partial-block, and multi-block inputs through
  the internal adapter. The same expected values verify the PRF operation at
  both eight-byte and 16-byte output lengths. Invalid keys and oversized PRF
  outputs must return errors.
- Session keys, device/host cryptograms, and command/response MAC-chain values
  use fixed outputs independently calculated with OpenSSL CMAC and
  [Yubico's reference derivation layout](https://developers.yubico.com/python-yubihsm/API_Documentation/_modules/yubihsm/core.html).
  Input construction and reproduction commands are recorded in the test file.

The protocol mock still shares the CMAC dependency with production. These fixed
expected values supplement its lifecycle tests; neither replaces a cryptographic
audit or testing against a physical device. Device cryptogram and response-MAC
verification use `crypto/subtle.ConstantTimeCompare`.
