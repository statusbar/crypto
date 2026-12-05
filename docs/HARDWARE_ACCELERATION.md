[← back to docs index](README.md)

# Hardware acceleration

`statusbar-crypto` ships both a portable C++23 software implementation
(`*_sw` functions) and a hardware-accelerated path (`*_hw` functions)
for the symmetric primitives that benefit most: AES, SHA-256, SHA-512,
and POLYVAL. The `_hw` entry points always exist — on a CPU without the
relevant instructions they delegate to the `_sw` implementation, so
callers never need to write platform `#ifdef`s.

## What HW is used where

| Primitive          | ARM64                                | x86-64                              | SW fallback                         |
|--------------------|--------------------------------------|-------------------------------------|-------------------------------------|
| AES-128 block      | ARMv8 Crypto (AESE / AESMC / AESD / AESIMC) | AES-NI (AESENC / AESENCLAST / AESDEC / AESDECLAST) | Constant-time bitsliced AES (no tables) |
| AES-256 block      | ARMv8 Crypto (14 rounds)             | AES-NI (14 rounds)                  | Same SW core, 14-round schedule     |
| AES-128 ×4 pipeline | ARMv8 Crypto interleaved        | AES-NI interleaved                  | Four sequential SW block calls      |
| SHA-256            | ARMv8.0 SHA-2 (SHA256H / SHA256H2 / SHA256SU0 / SHA256SU1) | SHA-NI (SHA256RNDS2 / SHA256MSG1 / SHA256MSG2) | Portable round-loop SW              |
| SHA-512            | ARMv8.2-A SHA-512 (SHA512H / SHA512H2 / SHA512SU0 / SHA512SU1) — *currently delegates to SW pending validation* | None (x86 has no SHA-512 ISA — delegates to SW) | Portable round-loop SW |
| POLYVAL (and GHASH, which AES-GCM computes through POLYVAL) | PMULL / PMULL2 (carry-less mul, part of ARMv8 AES feature set) | PCLMULQDQ                | GF(2^128) shift-and-XOR loops       |

CMAC, GCM, GCM-SIV, SIV, ECIES, HPKE, and the KDFs do not have dedicated HW paths
of their own — they inherit acceleration through the AES, SHA, and
POLYVAL primitives they consume.

## How dispatch works

Detection is centralized in `util/crypto_cpu.hpp`: every `_hw`
dispatcher calls `internal::cpu_aes_hw_active()` /
`cpu_sha256_hw_active()` / `cpu_polyval_hw_active()`, which combine a
compile-time gate with a runtime probe:

- **Compile-time gate.** The accelerated bodies only exist when the
  compiler was invoked with the relevant feature flags — `__AES__` /
  `__SHA__` / `__PCLMUL__` on x86-64, `__ARM_FEATURE_AES` /
  `__ARM_FEATURE_SHA2` on ARM64. crypto's CMake sets the cache variable
  `STATUSBAR_CRYPTO_ARCH_FLAGS` to `-mcpu=native+aes+sha2+sha3` on a
  native ARM64 build, `-march=armv8-a+crypto` on a cross-build, and
  `-maes;-mpclmul;-msha;-msse4.1` on x86-64 (see
  `crypto/statusbar/crypto/CMakeLists.txt`). Without the flags, the
  `_hw` files compile to pure-SW fallbacks.
- **Runtime probe.** x86-64 runs `__cpuid()` (AES-NI: leaf 1 ECX.25,
  SHA-NI: leaf 7 EBX.29, PCLMULQDQ: leaf 1 ECX.1). ARM64 checks
  `getauxval(AT_HWCAP)` on Linux and
  `sysctlbyname("hw.optional.arm.FEAT_*")` on macOS (see
  `util/crypto_cpu_arm.hpp`); executing the intrinsics on a core
  without the feature would raise SIGILL, so the probe is mandatory.
  Results are cached in function-local `static`s — one probe per
  process.

A single binary therefore runs correctly on both a capable and an
incapable CPU of the same architecture (useful for distro packaging),
dispatching per call:

```cpp
if (cpu_aes_hw_active()) { aes128_encrypt_block_ni(...); }
else                     { aes128_encrypt_block_sw(...); }
```

## SW fallback

The `_sw` functions are written in portable C++23 with no inline asm
and no intrinsics. They are the only path on:

- 32-bit targets (i386, ARM32, RISC-V32 — no `__int128`, no NEON crypto,
  no AES-NI). These targets also lose the high-level elliptic-curve
  wrappers — see `STATUSBAR_CRYPTO_HAS_INT128` in
  [`util`](UTIL_MODULE.md).
- ARM64 builds compiled without `+crypto` / `+sha2` / `+sha512`.
- x86-64 CPUs predating AES-NI (pre-Westmere), SHA-NI (pre-Goldmont /
  pre-Ice Lake client), or PCLMULQDQ (pre-Westmere).

The AES SW path is a constant-time bitsliced core
(`aes/aes_ct_internal.hpp`): the S-box is evaluated as the Boyar–Peralta
boolean circuit over eight bit planes, so there are no table lookups and
no secret-dependent branches — cache-timing safe by construction, and
exhaustively verified against the FIPS 197 tables in its unit test.
POLYVAL SW uses shift-and-XOR loops that are constant-time in algorithm
but not guaranteed so by the optimizer.

## Performance posture

`statusbar-crypto-bench` (built only when the CMake check
`STATUSBAR_HAS_INT128` passes) times the AES-128 block and SHA-256 on both
the software and the hardware path, so you can measure the gap on your own
CPU: `cmake --build build --target run-crypto-bench` (or `run-all-benches`).
It does not time POLYVAL. The `aes128_encrypt_blocks_x4_hw` pipelined
helper exists because AESENC has 3–4 cycle latency but
1-cycle throughput on modern cores — issuing four independent block
operations keeps the AES unit fed.

## Downgrade resistance

Historically the AES SW fallback used table lookups, making "disable the
hardware crypto" an attack rather than just a performance regression.
The fallback is now constant-time (see above), which removes the
side-channel payoff — but a silent downgrade is still a signal that the
platform is hiding CPU features (a hypervisor masking CPUID leaves, a
kernel booted with masked hwcaps, a container image running under
emulation, or a mis-set `STATUSBAR_CRYPTO_ARCH_FLAGS`), and still a
large silent performance change. Three mechanisms keep it visible and
controllable:

1. **No override knobs — invariant.** Detection depends only on the CPU
   and the compiled feature macros. There is deliberately no environment
   variable, config file, or API that can influence dispatch (contrast
   OpenSSL's `OPENSSL_ia32cap`, which lets anyone who controls the
   environment mask CPUID bits). This is enforced by the
   `statusbar_crypto/no_env_knobs` ctest, which fails the suite if any
   `getenv` call appears anywhere in the crypto sources. Keep it that
   way: new configuration must never reach `util/crypto_cpu.hpp`.

2. **Observable resolution.** `crypto_backend_report()` /
   `crypto_backend_summary()` (`util/crypto_backend.hpp`) report which
   implementation each family resolves to in this process. Long-running
   daemons log the one-line summary (`aes=hw sha256=hw sha512=sw
   polyval=hw`) once at startup, so a downgrade shows up as a log
   anomaly instead of going unnoticed.

3. **Fail closed (opt-in).** Configuring with
   `-DSTATUSBAR_CRYPTO_REQUIRE_HW=ON` makes the `_hw` dispatchers abort
   the process (with a message naming the primitive) instead of falling
   back, and makes the build error out if the arch flags don't compile
   the hardware paths at all. Use it for deployments on known-capable
   hardware, where a software fallback can only mean the platform is
   lying. SHA-512 is exempt — it has no hardware backend yet, so there
   is nothing to require. Know your SoC before you turn it on: the
   Raspberry Pi 5's BCM2712 (Cortex-A76) has the ARMv8 crypto
   extensions (its `/proc/cpuinfo` lists `aes pmull sha2`), so the
   option works there. The Pi 4's BCM2711 (Cortex-A72) does not have
   them, so a `REQUIRE_HW` build aborts on a Pi 4.

## Disabling HW

There is no dedicated `ENABLE_HW=OFF` switch, and deliberately no
runtime switch at all (see "Downgrade resistance"). To force the SW
path:

- **Configure-time**, ARM64: pass `-DSTATUSBAR_CRYPTO_ARCH_FLAGS=` (empty
  string) to remove the `+crypto`/`+sha2` flags so the `__ARM_FEATURE_*`
  macros are not defined and every `_hw` file compiles to its SW
  fallback.
- **Configure-time**, x86-64: same idea, set `STATUSBAR_CRYPTO_ARCH_FLAGS`
  to a value that omits `-maes`, `-msha`, `-mpclmul`. The runtime
  CPUID dispatch will then never see the HW code paths because the
  `__AES__` / `__SHA__` / `__PCLMUL__` macros that gate the intrinsics
  are undefined.
- **Source-level**: call the `_sw` functions directly. The headers
  (`aes128.hpp`, `sha256.hpp`, `polyval_sw.hpp`, …) declare them as
  first-class public API alongside their `_hw` counterparts.

The fuzzer harnesses generally call `_sw` directly (see
[FUZZING.md](FUZZING.md)) so that a single corpus exercises a
deterministic implementation regardless of host CPU; the POLYVAL
fuzzer additionally cross-checks `_sw` against `_hw` for equivalence.

## Further reading

- [`aes`](AES_MODULE.md), [`sha`](SHA_MODULE.md), [`polyval`](POLYVAL_MODULE.md)
  — per-primitive overviews with their `_sw` / `_hw` function tables.
- [FUZZING.md](FUZZING.md) — fuzzer harnesses and how they treat HW vs SW.
- [`util`](UTIL_MODULE.md) — `STATUSBAR_CRYPTO_HAS_INT128`, the other
  feature-gate that affects which curve implementations are built.
