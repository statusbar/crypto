# statusbar-crypto documentation

The `statusbar-crypto` package is a from-scratch C++23 cryptographic
toolkit covering symmetric ciphers (AES-128 / AES-256 block and CMAC,
with CBC, GCM, GCM-SIV and SIV modes), hashes (SHA-256 / SHA-512 / HMAC,
POLYVAL), key-derivation functions (HKDF, KDF2), elliptic-curve
primitives (Curve25519 / Ed25519 / X25519 / P-256), DL/ECIES, HPKE
(RFC 9180), and PKCS#8 / SPKI DER encoding. Every public-key algorithm
here is classical; none is post-quantum. Each module
is documented in its own overview file; pick a module to get a
two-minute orientation, then dive into its headers under
`statusbar/crypto/<module>/`.

## Module overviews

| Module       | Purpose                                                                             | Link                                       |
|--------------|-------------------------------------------------------------------------------------|--------------------------------------------|
| aes          | AES-128 / AES-256 block cipher and AES-CMAC with SW + HW implementations.           | [AES_MODULE.md](AES_MODULE.md)             |
| aes_cbc      | AES-256-CBC with a null IV and PKCS#7 padding (IEEE 1363a-2004 §14.3.2).            | [AES_CBC_MODULE.md](AES_CBC_MODULE.md)     |
| aes_gcm      | AES-128 / AES-256 GCM AEAD, 96-bit nonce (NIST SP 800-38D, RFC 5116).               | [AES_GCM_MODULE.md](AES_GCM_MODULE.md)     |
| aes_gcm_siv  | AES-128 / AES-256 GCM-SIV nonce-misuse-resistant AEAD (RFC 8452).                   | [AES_GCM_SIV_MODULE.md](AES_GCM_SIV_MODULE.md) |
| aes_siv      | AES-128 / AES-256 SIV deterministic authenticated encryption (RFC 5297).            | [AES_SIV_MODULE.md](AES_SIV_MODULE.md)     |
| sha          | SHA-256 / SHA-512 hashes and HMAC-SHA-256 (FIPS 180-4, RFC 2104).                   | [SHA_MODULE.md](SHA_MODULE.md)             |
| polyval      | POLYVAL GF(2^128) universal hash used by AES-GCM-SIV and by AES-GCM's GHASH (RFC 8452). | [POLYVAL_MODULE.md](POLYVAL_MODULE.md)     |
| hkdf         | HKDF-SHA-256 extract / expand / one-shot key derivation (RFC 5869).                 | [HKDF_MODULE.md](HKDF_MODULE.md)           |
| kdf2         | KDF2-SHA-256 counter-mode key derivation (IEEE 1363a-2004 §13.2).                   | [KDF2_MODULE.md](KDF2_MODULE.md)           |
| 25519        | Curve25519 field/group ops, Ed25519 sign/verify, X25519 ECDH (RFC 7748 / 8032).     | [25519_MODULE.md](25519_MODULE.md)         |
| p256         | NIST P-256 field/group ops, ECDH, and ECDSA sign/verify (FIPS 186-5, SEC 2).        | [P256_MODULE.md](P256_MODULE.md)           |
| ecies        | DL/ECIES hybrid encryption over P-256 (IEEE 1363a-2004 §11.3, IEEE 1722-2016 §17).  | [ECIES_MODULE.md](ECIES_MODULE.md)         |
| hpke         | HPKE: DHKEM(P-256 or X25519, HKDF-SHA256) / HKDF-SHA256 / AES-GCM, four modes (RFC 9180). | [HPKE_MODULE.md](HPKE_MODULE.md)           |
| pkcs8        | PKCS#8 / SPKI DER import & export for Ed25519 and P-256 keys (RFC 5958 / 8410).     | [PKCS8_MODULE.md](PKCS8_MODULE.md)         |
| util         | Secure-zero RAII containers, signing-key concepts, int128 detection, CPU probes and backend report, fuzzer helpers. | [UTIL_MODULE.md](UTIL_MODULE.md)           |

## Topic guides

In-depth references that go beyond the per-module overviews:

- [HARDWARE_ACCELERATION.md](HARDWARE_ACCELERATION.md) — which primitives use ARMv8 Crypto / AES-NI / PCLMUL / SHA-NI vs the SW fallback.
- [FUZZING.md](FUZZING.md) — what each `*_fuzzer.cpp` harness covers; how to run a focused campaign.

Build options shared by every statusbar package (sanitizers, coverage,
fuzzing, clang-tidy, toolchains) are in statusbar-core's
[docs/BUILD_SYSTEM.md](../../core/docs/BUILD_SYSTEM.md) (path as in an
umbrella checkout). Release notes are in the statusbar umbrella
repository, under `docs/releases/` (`../../docs/releases/` from this
folder in an umbrella checkout).

## History

Older notes kept for the record. They are not maintained and may be
wrong today.

- [history/AES128_VS_AES256_REPORT.md](history/AES128_VS_AES256_REPORT.md) — May 2026 design note on AES-128 vs AES-256 for AVB stream encryption.
