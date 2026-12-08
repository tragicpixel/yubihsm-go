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

Production no longer requires `golang.org/x/crypto`. The historical regression
runner adds its former pinned version only to temporary historical snapshots,
whose original authentication code still imports it.

## CMAC dependency decision

The dependency remains pinned to
`github.com/enceve/crypto v0.0.0-20160707101852-34d48bb93815`.
Its [upstream README](https://github.com/enceve/crypto) discourages production use
and does not promise a stable API. That is an unresolved maintenance concern;
passing known-answer tests does not establish a security audit or ongoing
upstream support.

The reviewed alternatives did not establish a stronger supported replacement:
[aead/cmac](https://pkg.go.dev/github.com/aead/cmac) lists a 2016 revision,
[jacobsa/crypto/cmac](https://pkg.go.dev/github.com/jacobsa/crypto/cmac) lists a
2019 revision, and [CIRCL's package inventory](https://pkg.go.dev/github.com/cloudflare/circl)
does not provide a public CMAC package. This pass retains the existing pin and
adds independent correctness checks. A future dependency replacement should
evaluate maintenance, provenance, and review history, then pass the same vectors
and device interoperability tests. This review was not a complete vulnerability
scan and makes no claim that the dependency is vulnerability-free.

## Independent test evidence

- PBKDF2 expected values were calculated with Python's OpenSSL-backed
  `hashlib.pbkdf2_hmac`, covering the default password, empty password, UTF-8,
  and an embedded NUL. Tests also verify the encryption/MAC split.
- AES-CMAC uses four published [NIST AES-CMAC examples](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Standards-and-Guidelines/documents/examples/AES_CMAC.pdf),
  covering empty, complete-block, partial-block, and multi-block inputs,
  including incremental writes and reset.
- Session keys, device/host cryptograms, and command/response MAC-chain values
  use fixed outputs independently calculated with OpenSSL CMAC and
  [Yubico's reference derivation layout](https://developers.yubico.com/python-yubihsm/API_Documentation/_modules/yubihsm/core.html).
  Input construction and reproduction commands are recorded in the test file.

The protocol mock still shares the CMAC dependency with production. These fixed
expected values supplement its lifecycle tests; neither replaces a cryptographic
audit or testing against a physical device. Device cryptogram and response-MAC
verification use `crypto/subtle.ConstantTimeCompare`.
