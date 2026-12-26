// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// PKCS#8 and SPKI encoding for NIST P-256 keys

#include "statusbar/crypto/util/crypto_has_int128.hpp"

#if STATUSBAR_CRYPTO_HAS_INT128

#    include "statusbar/crypto/p256/p256.hpp"
#    include "statusbar/crypto/p256/p256_ecdsa.hpp"
#    include "statusbar/crypto/pkcs8/der_internal.hpp"
#    include "statusbar/crypto/pkcs8/pkcs8_p256.hpp"
#    include "statusbar/crypto/pkcs8/pkcs8_p256_constants.hpp"
#    include "statusbar/crypto/util/crypto_util_internal.hpp"

#    include <cstring>

namespace statusbar::crypto {

using internal::der_take_bit_string_header;
using internal::der_take_byte;
using internal::der_take_exact;
using internal::der_take_header;
using internal::der_take_one_byte_integer_in;
using internal::der_take_outer_header;
using internal::span_copy;
using std::span;

constexpr auto& p256_algorithm_id = constants::p256_algorithm_id;
constexpr auto& spki_p256_prefix = constants::spki_p256_prefix;
constexpr auto& pkcs8_p256_prefix = constants::pkcs8_p256_prefix;

//
// P-256 SPKI export
//

auto spki_export_p256(P256PublicKey const& pk) -> std::array<uint8_t, spki_p256_der_size>
{
    std::array<uint8_t, spki_p256_der_size> der{};
    span_copy(span(der).first(sizeof(spki_p256_prefix)), span<uint8_t const>(spki_p256_prefix, sizeof(spki_p256_prefix)));
    span_copy(span(der).subspan(sizeof(spki_p256_prefix), 64), span<uint8_t const>(pk.data));
    return der;
}

//
// P-256 SPKI import
//

namespace {

// Walk a P-256 SubjectPublicKeyInfo down to its point. True when pos is left
// at the 64 bytes x || y of an uncompressed point that is the final element,
// ending exactly at the buffer end (which rejects trailing data inside the
// SEQUENCE).
auto spki_p256_locate_point(span<uint8_t const> der, size_t& pos) -> bool
{
    if (der.size() < spki_p256_der_size) {
        return false;
    }
    // Outer SEQUENCE, spanning the entire buffer
    if (!der_take_outer_header(der, pos, 0x30)) {
        return false;
    }
    // AlgorithmIdentifier (21 bytes exact match)
    if (!der_take_exact(der, pos, p256_algorithm_id)) {
        return false;
    }
    // BIT STRING with unused bits = 0
    if (!der_take_bit_string_header(der, pos, 66)) {
        return false;
    }
    // Uncompressed point marker = 0x04
    if (!der_take_byte(der, pos, 0x04)) {
        return false;
    }
    return (pos + 64) == der.size();
}

// True when the key's bytes decode to a point on the curve.
auto p256_public_key_is_on_curve(P256PublicKey const& pk) -> bool
{
    auto point = p256_decode_point_uncompressed(pk.data);
    return point && p256_point_on_curve(*point);
}

}  // namespace

auto spki_import_p256(span<uint8_t const> der) -> std::optional<P256PublicKey>
{
    size_t pos = 0;
    if (!spki_p256_locate_point(der, pos)) {
        return std::nullopt;
    }

    P256PublicKey pk{};
    span_copy(pk.data, der.subspan(pos, 64));

    // Validate point is on curve
    if (!p256_public_key_is_on_curve(pk)) {
        return std::nullopt;
    }

    return pk;
}

//
// P-256 PKCS#8 export
//

auto pkcs8_export_p256(P256PrivateKey const& sk) -> std::array<uint8_t, pkcs8_p256_der_size>
{
    std::array<uint8_t, pkcs8_p256_der_size> der{};
    span_copy(span(der).first(sizeof(pkcs8_p256_prefix)), span<uint8_t const>(pkcs8_p256_prefix, sizeof(pkcs8_p256_prefix)));
    span_copy(span(der).subspan(sizeof(pkcs8_p256_prefix), 32), span<uint8_t const>(sk.data).first<32>());
    return der;
}

//
// P-256 PKCS#8 import
//

namespace {

// Walk a P-256 PrivateKeyInfo down to the contents of the OCTET STRING that
// wraps its ECPrivateKey. True when pos is left there.
auto pkcs8_p256_enter_ec_private_key(span<uint8_t const> der, size_t& pos) -> bool
{
    if (der.size() < pkcs8_p256_der_size) {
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
    // AlgorithmIdentifier (21 bytes exact match)
    if (!der_take_exact(der, pos, p256_algorithm_id)) {
        return false;
    }
    // OCTET STRING (wrapping ECPrivateKey)
    return der_take_header(der, pos, 0x04).has_value();
}

// Walk an ECPrivateKey down to its private scalar. Gives the scalar's
// length with pos left at its first byte, or nothing on error.
auto ec_private_key_take_scalar_header(span<uint8_t const> der, size_t& pos) -> std::optional<size_t>
{
    // ECPrivateKey SEQUENCE
    if (!der_take_header(der, pos, 0x30).has_value()) {
        return std::nullopt;
    }
    // ECPrivateKey version (must be 1)
    if (!der_take_one_byte_integer_in(der, pos, 0x01, 0x01)) {
        return std::nullopt;
    }
    // OCTET STRING (private scalar)
    return der_take_header(der, pos, 0x04);
}

// Copy the private scalar of scalar_len bytes at pos into a 32-byte array.
// Some implementations pad or strip leading zeros, so 31 bytes are taken with
// a zero put before them, and 33 bytes are taken without their first, which
// must be zero. False for any other length. The scalar_len bytes at pos must
// lie inside der, which der_take_header() has checked.
auto p256_copy_scalar(span<uint8_t const> der, size_t pos, size_t scalar_len, SecureArray<32>& scalar) -> bool
{
    if (scalar_len == 32) {
        span_copy(scalar, der.subspan(pos, 32));
    } else if (scalar_len == 31) {
        // Left-pad with zero
        span_copy(span(scalar).subspan(1, 31), der.subspan(pos, 31));
    } else if ((scalar_len == 33) && (der[pos] == 0x00)) {
        // Strip leading zero pad
        span_copy(scalar, der.subspan(pos + 1, 32));
    } else {
        return false;
    }
    return true;
}

// Take the private scalar of an ECPrivateKey at pos into a 32-byte array.
// False when the ECPrivateKey does not parse or its scalar has a length this
// reader does not take.
auto ec_private_key_take_scalar(span<uint8_t const> der, size_t& pos, SecureArray<32>& scalar) -> bool
{
    auto const scalar_len = ec_private_key_take_scalar_header(der, pos);
    if (!scalar_len.has_value()) {
        return false;
    }
    return p256_copy_scalar(der, pos, *scalar_len, scalar);
}

}  // namespace

auto pkcs8_import_p256(span<uint8_t const> der) -> std::optional<P256PrivateKey>
{
    size_t pos = 0;
    if (!pkcs8_p256_enter_ec_private_key(der, pos)) {
        return std::nullopt;
    }
    SecureArray<32> scalar{};
    if (!ec_private_key_take_scalar(der, pos, scalar)) {
        return std::nullopt;
    }

    // Construct keypair from raw scalar (validates scalar in [1, n-1])
    return p256_keypair_from_scalar(scalar);
}

}  // namespace statusbar::crypto

#endif  // STATUSBAR_CRYPTO_HAS_INT128
