# statusbar-crypto

A C++23 cryptography library written from scratch on statusbar-core. It was
built to sign and encrypt AVTP traffic in statusbar-avb, and works as a
general library.

- **Symmetric:** AES-128/256 block and CMAC; AES-256-CBC-IV0; AES-GCM,
  AES-GCM-SIV and AES-SIV (128 and 256); SHA-256, SHA-512 and
  HMAC-SHA-256; POLYVAL; HKDF and KDF2.
- **Public key:** X25519, Ed25519, and P-256 ECDH and ECDSA; ECIES
  (IEEE 1363a, the IEEE 1722 ECC1 profile over P-256, plus an X25519
  profile); HPKE (RFC 9180, DHKEM P-256 or X25519, AES-GCM); PKCS#8 and
  SPKI DER for Ed25519 and P-256 keys.
- **Hardware paths:** AES, SHA-256 and POLYVAL (which GHASH also runs on)
  use the ARMv8 crypto extensions or AES-NI, PCLMULQDQ and SHA-NI when the
  CPU has them, picked at run time. Without them the software AES is
  constant-time bitsliced code with no tables.
- **Classical only:** every public-key algorithm here is classical; none
  is post-quantum (no ML-KEM, ML-DSA or SLH-DSA).
- **Unaudited and pre-release.**

Build and test: `./local-build.sh` (needs a statusbar-core build in
`../core`; the script configures, builds and runs ctest).

Read next: [docs/README.md](docs/README.md), a page per module, plus the
hardware acceleration and fuzzing guides.

> Portions of this repository were developed with assistance from Claude,
> an AI model by Anthropic. All reference material used in this process
> came from my own original open source implementations of these
> cryptographic primitives, with Claude assisting in refactoring and in
> validating conformance against the published RFC, FIPS, and NIST CAVP
> test vectors. All architectural decisions, final implementations, and
> engineering judgments are my own, and any errors are mine alone.

> **Status: pre-release — unaudited.** This library has not been independently
> audited. While care has been taken with constant-time operations, side-channel
> resistance, and conformance to standards (RFCs, FIPS, NIST CAVP test vectors),
> the cryptographic implementations have not been validated by third-party
> review or by automated constant-time tooling (`ctgrind` / `dudect`). For
> production use where strong cryptographic guarantees matter, prefer a vetted
> library such as libsodium, BoringSSL, or OpenSSL.

## Overview

Everything builds into one static library, `statusbar::crypto`, on top of
`statusbar-core`. Implementations are checked against RFC, FIPS, NIST CAVP,
Wycheproof and CFRG test vectors, cross-checked against a Python reference
(`cryptography` + `pycryptodome`), and every byte parser is fuzzed with
libFuzzer.

The elliptic-curve code has a 64-bit path (needs `__int128`) and a 32-bit
reduced-radix path. On targets without `__int128` only the 32-bit field code
builds, and the high-level curve wrappers, ECIES, HPKE, PKCS#8 and the
benchmark are left out. See [docs/UTIL_MODULE.md](docs/UTIL_MODULE.md).

## Quick start

```bash
# Local build + unit tests (Clang + libc++ toolchain, applied automatically)
./local-build.sh

# Reproducible Debian .deb in ../deb-output/ (statusbar-core .debs must already be there)
./container-build.sh

# A sanitizer build (one sanitizer per build directory)
./local-build.sh -DENABLE_ASAN=ON

# Fuzzers (on by default on Linux with Clang)
cmake --build build --target fuzz-smoke   # quick pass
cmake --build build --target fuzz-all     # 30 s per fuzzer
```

## Modules

One library, `statusbar::crypto`, with a directory per module under
`statusbar/crypto/`: `aes`, `aes_cbc`, `aes_gcm`, `aes_gcm_siv`, `aes_siv`,
`sha`, `polyval`, `hkdf`, `kdf2`, `25519`, `p256`, `ecies`, `hpke`, `pkcs8`
and `util`. [docs/README.md](docs/README.md) has a page for each.

## Building

This package depends on statusbar-core. Export the packages into one
directory so the trees sit side by side, and build core first:

    statusbar-core -> statusbar-crypto

This package then finds core through its **local build tree**; nothing is
installed, so your system stays clean.

**Quick path:** run `./local-build.sh`. It looks for core's build directory
in a sibling checkout (`../statusbar-core/build/` or `../core/build/`),
falls back to `$STATUSBAR_CORE_DIR`, and passes `-Dstatusbar-core_DIR` to
cmake. It takes the toolchain file from `../core/cmake/` (or from an
installed core-dev package). Extra arguments go to cmake configure
(`./local-build.sh -DENABLE_ASAN=ON`). The script echoes its cmake command
with `set -x`, so you can copy the flags into an IDE.

**Manual / IDE configuration:**

```
cmake -S . -B build -G Ninja --toolchain ../core/cmake/toolchain-clang.cmake \
  -Dstatusbar-core_DIR=../core/build
cmake --build build
ctest --test-dir build
```

Use absolute paths if the packages are not siblings. In an IDE, add a
`statusbar-core_DIR` cache entry pointing at core's build directory.

### Build options of this package

| Option | Default | Effect |
|---|---|---|
| `STATUSBAR_CRYPTO_ARCH_FLAGS` | `-mcpu=native+aes+sha2+sha3` (arm64 native), `-march=armv8-a+crypto` (arm64 cross, and the arm64 packages of `scripts/container-build.sh`), `-maes;-mpclmul;-msha;-msse4.1` (x86-64) | Compiler flags that compile in the hardware paths. Set it to an empty string to build software only. |
| `STATUSBAR_CRYPTO_REQUIRE_HW` | `OFF` | Abort instead of falling back to software when the CPU lacks the crypto instructions. |

Both are described in [docs/HARDWARE_ACCELERATION.md](docs/HARDWARE_ACCELERATION.md).

### Shared build machinery

The toolchain, sanitizer (`ENABLE_ASAN`, `ENABLE_UBSAN`, `ENABLE_TSAN`),
coverage (`ENABLE_COVERAGE`), fuzzing (`ENABLE_FUZZING`) and clang-tidy
options and targets come from statusbar-core's cmake files and work the same
in every statusbar package. They are documented once, in core's
[docs/BUILD_SYSTEM.md](../core/docs/BUILD_SYSTEM.md) (path as in an umbrella
checkout).

## Benchmarks

`statusbar-crypto-bench` (`statusbar/crypto/crypto_bench_tool.cpp`) is
built where `__int128` exists. Run it through CMake, which rebuilds it
first:

```
cmake --build build --target run-crypto-bench
```

or directly with `./build/statusbar/crypto/statusbar-crypto-bench`.

It prints mean, median, standard deviation, min, max, p95 and p99 for:

- AES-128 block encrypt (software and hardware paths), block decrypt, the
  four-block pipeline and key expansion;
- AES-128-CMAC over 16 to 4096 bytes;
- SHA-256 (software and hardware paths) over 32 to 16384 bytes;
- HMAC-SHA-256 over the same sizes;
- elliptic-curve field math: Curve25519 and P-256 field multiply, square
  and invert, and P-256 scalar multiply, each on the 64-bit and the
  32-bit implementation.

It does not time the modes (CBC, GCM, GCM-SIV, SIV), the KDFs, or whole
public-key operations.

## Fuzz testing

Every primitive that reads untrusted bytes has a libFuzzer fuzzer.
[docs/FUZZING.md](docs/FUZZING.md) lists them and says how to run one.

## Python helpers

`python/crypto/` holds a Python mirror of the C++ API
(`statusbar_crypto.py`), its self-tests, a cross-check that drives the C++
`statusbar-avtp-crypto-tool` (from statusbar-avb) against Python reference
output from `cryptography` + `pycryptodome`, and the scripts that generate
the known-answer test headers (`gen_aes_gcm_kats.py`, `gen_ecies_kats.py`,
`gen_hpke_kats.py`, `gen_kdf2_kats.py`).

The scripts use [`uv`](https://docs.astral.sh/uv/) for inline dependencies
(PEP 723):

```
# Self-tests of the Python mirror
uv run python/crypto/statusbar_crypto_test.py

# Cross-check against the C++ tool (needs a statusbar-avb build)
uv run python/crypto/avtp_crypto_cross_check.py --build-dir ../avb/build
```

`cmake --build build --target python-crypto-tests` runs the self-tests.
When `uv` is on `PATH`, ctest also runs the cross-check as
`statusbar_crypto/python_cross_check`; it reports "skipped" when the avb
tool is not in the build.

On install, the Python modules go to
`${STATUSBAR_PYTHON_DIST_PACKAGES}/statusbar_crypto` and
`avtp_crypto_cross_check.py` goes to `bin/`.
`STATUSBAR_PYTHON_DIST_PACKAGES` comes from core and defaults to
`/usr/lib/python3/dist-packages`, the directory Debian's python3 reads. A
relative value is taken under the install prefix, which is what TGZ and ZIP
archive builds need.

## Installing

```
cmake --install build --prefix <prefix>
```

## Packaging

A standalone build configures CPack (core's
`statusbar_package_cpack_defaults`): TGZ and ZIP archives everywhere, plus
DEB and, when `rpmbuild` is present, RPM on Linux. Run `cpack` in the build
directory. It produces:

- `statusbar-crypto`: the Python helper modules and the cross-check
  script. The DEB depends on `python3`, `python3-cryptography (>= 43.0)` and
  `python3-pycryptodome (>= 3.20)`.
- `statusbar-crypto-dev` / `-devel`: headers, the static library and the
  CMake package config. It depends on `statusbar-core-dev`.

### Reproducible Debian packages

`./container-build.sh` builds this package's `.deb`s inside a Debian
container, with no local toolchain needed. Output lands in `../deb-output/`
(override with `DEB_OUTPUT`); `DEBIAN_VERSION` and `TARGET_PLATFORM` pick
the base image and architecture. On a trixie base the image takes the Linux
UAPI headers (`linux-libc-dev`) from trixie-backports, the same as the other
statusbar packages.

The statusbar-core `.deb`s must already be in `../deb-output/`: run
`./container-build.sh` in a sibling statusbar-core checkout first.
