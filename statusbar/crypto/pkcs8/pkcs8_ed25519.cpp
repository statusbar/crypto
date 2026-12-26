// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// PKCS#8 and SPKI encoding for Ed25519 keys

// PKCS#8 / SPKI for Ed25519 is pure DER/ASN.1 byte work plus the high-level
// ed25519_keypair_from_seed (byte API) — no field or point type crosses any
// boundary — so this file is backend-agnostic and needs no __int128 gate.

#include "statusbar/crypto/pkcs8/pkcs8_ed25519.hpp"

#include "statusbar/crypto/25519/ed25519.hpp"
#include "statusbar/crypto/pkcs8/der_internal.hpp"
#include "statusbar/crypto/pkcs8/pkcs8_ed25519_constants.hpp"
#include "statusbar/crypto/util/crypto_util_internal.hpp"

#include <cstring>

namespace statusbar::crypto {

using internal::der_take_bit_string_header;
using internal::der_take_exact;
using internal::der_take_header;
using internal::der_take_one_byte_integer_in;
using internal::der_take_outer_header;
using internal::span_copy;
using std::span;

constexpr auto& ed25519_algorithm_id = constants::ed25519_algorithm_id;
constexpr auto& spki_ed25519_prefix = constants::spki_ed25519_prefix;
constexpr auto& pkcs8_ed25519_prefix = constants::pkcs8_ed25519_prefix;

//
// Ed25519 SPKI export
//

auto spki_export_ed25519(Ed25519PublicKey const& pk) -> std::array<uint8_t, spki_ed25519_der_size>
{
    std::array<uint8_t, spki_ed25519_der_size> der{};
    span_copy(span(der).first(sizeof(spki_ed25519_prefix)), span<uint8_t const>(spki_ed25519_prefix, sizeof(spki_ed25519_prefix)));
    span_copy(span(der).subspan(sizeof(spki_ed25519_prefix), 32), span<uint8_t const>(pk.data).first<32>());
    return der;
}

//
// Ed25519 SPKI import
//

namespace {

// Walk an Ed25519 SubjectPublicKeyInfo down to its key. True when pos is left
// at a 32-byte public key that is the final element, ending exactly at the
// buffer end (which rejects trailing data inside the SEQUENCE).
auto spki_ed25519_locate_key(span<uint8_t const> der, size_t& pos) -> bool
{
    if (der.size() < spki_ed25519_der_size) {
        return false;
    }
    // Outer SEQUENCE, spanning the entire buffer
    if (!der_take_outer_header(der, pos, 0x30)) {
        return false;
    }
    // AlgorithmIdentifier (7 bytes exact match)
    if (!der_take_exact(der, pos, ed25519_algorithm_id)) {
        return false;
    }
    // BIT STRING with unused bits = 0
    if (!der_take_bit_string_header(der, pos, 33)) {
        return false;
    }
    return (pos + 32) == der.size();
}

}  // namespace

auto spki_import_ed25519(span<uint8_t const> der) -> std::optional<Ed25519PublicKey>
{
    size_t pos = 0;
    if (!spki_ed25519_locate_key(der, pos)) {
        return std::nullopt;
    }

    Ed25519PublicKey pk{};
    span_copy(span(pk.data).first<32>(), der.subspan(pos, 32));
    return pk;
}

//
// Ed25519 PKCS#8 export
//

auto pkcs8_export_ed25519(span<uint8_t const, 32> seed) -> std::array<uint8_t, pkcs8_ed25519_der_size>
{
    std::array<uint8_t, pkcs8_ed25519_der_size> der{};
    span_copy(
        span(der).first(sizeof(pkcs8_ed25519_prefix)), span<uint8_t const>(pkcs8_ed25519_prefix, sizeof(pkcs8_ed25519_prefix)));
    span_copy(span(der).subspan(sizeof(pkcs8_ed25519_prefix), 32), span<uint8_t const, 32>(seed));
    return der;
}

//
// Ed25519 PKCS#8 import
//

namespace {

// Walk an Ed25519 PrivateKeyInfo down to its seed. True when pos is left at
// the 32-byte seed inside the inner OCTET STRING.
auto pkcs8_ed25519_locate_seed(span<uint8_t const> der, size_t& pos) -> bool
{
    if (der.size() < pkcs8_ed25519_der_size) {
        return false;
    }
    // Outer SEQUENCE, spanning the entire buffer
    if (!der_take_outer_header(der, pos, 0x30)) {
        return false;
    }
    // Version INTEGER (accept 0 or 1)
    if (!der_take_one_byte_integer_in(der, pos, 0x00, 0x01)) {
        return false;
    }
    // AlgorithmIdentifier (7 bytes exact match)
    if (!der_take_exact(der, pos, ed25519_algorithm_id)) {
        return false;
    }
    // Outer OCTET STRING (wrapping CurvePrivateKey)
    if (!der_take_header(der, pos, 0x04).has_value()) {
        return false;
    }
    // Inner OCTET STRING (the actual 32-byte seed). Bounds check only: an
    // optional [1] publicKey (RFC 8410) may legitimately follow the private
    // key, so the seed is not required to be the last element. Trailing data
    // after the whole structure is already rejected by the outer SEQUENCE
    // spanning the buffer.
    return der_take_header(der, pos, 0x04) == std::optional<size_t>{32};
}

}  // namespace

auto pkcs8_import_ed25519(span<uint8_t const> der) -> std::optional<Ed25519PrivateKey>
{
    size_t pos = 0;
    if (!pkcs8_ed25519_locate_seed(der, pos)) {
        return std::nullopt;
    }

    // Extract seed and generate keypair (SecureArray zeroes on destruction)
    SecureArray<32> seed{};
    span_copy(seed, der.subspan(pos, 32));

    auto sk = ed25519_keypair_from_seed(seed);
    return sk;
}

}  // namespace statusbar::crypto
