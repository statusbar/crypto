// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

/// @file aes_common_internal.hpp
/// @brief Internal shared CMAC helpers for statusbar_crypto AES.
///
/// CMAC subkey derivation, the templated CMAC cores, and constant-time
/// comparison, shared between the AES-128 and AES-256 implementations.
/// Not part of the public API — used only by aes128.cpp and aes256.cpp.
///
/// Every object a CMAC computation keeps a key-derived value in on its way
/// to the tag - L, the subkeys, the chaining value and the masked last
/// block - is a SecureArray and so is zeroed when it goes out of scope. That
/// covers the objects this file names. It does not cover registers, or the
/// stack frame of the block cipher that is passed in.
///
/// The block-cipher round primitives (SubBytes and friends) live in
/// aes_ct_internal.hpp as a constant-time bitsliced core; this module
/// deliberately contains no S-box tables and no secret-indexed lookups.

#pragma once

#include "statusbar/buffer/span_utils.hpp"
#include "statusbar/crypto/util/secure_array.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>

namespace statusbar::crypto {

/// @brief AES block size in bytes (128 bits), shared by AES-128 and AES-256.
inline constexpr size_t aes_block_size = 16;

namespace internal {

/// @brief Left-shift a 16-byte block by 1 bit (big-endian bit order).
///
/// Used in CMAC subkey derivation to compute K1 = L << 1 and K2 = K1 << 1.
/// @param block The 16-byte block to shift in place.
void left_shift_one(std::array<uint8_t, aes_block_size>& block);

/// @brief Constant-time 16-byte comparison for CMAC tag verification.
///
/// Uses fixed-size spans to eliminate the variable-time size check.
/// The comparison accumulates XOR differences so timing is independent of content.
/// @param a First 16-byte value.
/// @param b Second 16-byte value.
/// @return true if a and b are byte-wise identical.
auto constant_time_equal(std::span<uint8_t const, aes_block_size> a, std::span<uint8_t const, aes_block_size> b) -> bool;

/// @brief CMAC subkey pair (K1, K2) derived from the encrypted zero block L.
///
/// Both subkeys are zeroed when the pair is destroyed.
struct CmacSubkeys
{
    SecureArray<aes_block_size> K1{};  ///< First subkey.
    SecureArray<aes_block_size> K2{};  ///< Second subkey.
};

/// @brief CMAC subkey derivation (RFC 4493 / NIST SP 800-38B, constant-time).
///
/// Computes K1 = (L << 1) ^ (msb(L) ? Rb : 0) and K2 = (K1 << 1) ^ (msb(K1) ? Rb : 0),
/// where Rb = 0x87 is the block cipher reduction constant for 128-bit blocks.
/// Uses constant-time masking instead of branching on the MSB to prevent timing leaks.
/// @param L The encrypted zero block E(K, 0^128).
/// @return Subkey pair {K1, K2}.
auto cmac_derive_subkeys(std::array<uint8_t, aes_block_size> const& L) -> CmacSubkeys;

/// @brief The CMAC subkeys of a block cipher (RFC 4493 step 1).
///
/// Encrypts the zero block to get L and derives K1 and K2 from it.
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @return Subkey pair {K1, K2}.
template <typename EncryptFn>
auto cmac_subkeys(EncryptFn& encrypt_block) -> CmacSubkeys
{
    SecureArray<aes_block_size> L{};
    encrypt_block(std::span<uint8_t, aes_block_size>(L));
    return cmac_derive_subkeys(L);
}

/// @brief Finish the last CMAC block M_last in place (RFC 4493 step 4).
///
/// A complete last block is XORed with K1. A partial one gets the 10* padding
/// after its @p remaining message bytes and is XORed with K2.
/// @param last The last block: @p remaining message bytes, then zeros.
/// @param remaining Message bytes in the last block: 16 when complete, and
///        fewer than 16 otherwise, since the padding byte is written at that index.
/// @param complete True when the last block is a whole block of message.
/// @param subkeys The cipher's CMAC subkeys.
inline void cmac_mask_last_block(
    std::array<uint8_t, aes_block_size>& last, size_t remaining, bool complete, CmacSubkeys const& subkeys)
{
    if (complete) {
        for (size_t j = 0; j < aes_block_size; ++j) {
            last[j] ^= subkeys.K1[j];
        }
    } else {
        last[remaining] = 0x80;
        for (size_t j = 0; j < aes_block_size; ++j) {
            last[j] ^= subkeys.K2[j];
        }
    }
}

/// @brief The closing CMAC step (RFC 4493 steps 6 and 7): T = E(K, X XOR M_last).
///
/// Works in the caller's X, so the step makes no copy of the chaining value
/// or of the tag.
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param X The chaining value after every block but the last; holds the tag on return.
/// @param last The finished last block M_last.
template <typename EncryptFn>
void cmac_final_block(
    EncryptFn& encrypt_block, std::array<uint8_t, aes_block_size>& X, std::array<uint8_t, aes_block_size> const& last)
{
    for (size_t j = 0; j < aes_block_size; ++j) {
        X[j] ^= last[j];
    }
    encrypt_block(std::span<uint8_t, aes_block_size>(X));
}

/// @brief The CMAC chaining value over every block of a message but the last (RFC 4493 step 6).
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param message Input data.
/// @param n Number of blocks in the message, counting a partial last block.
/// @return X after n - 1 blocks; all zeros when n is 1.
template <typename EncryptFn>
auto cmac_chain(EncryptFn& encrypt_block, std::span<uint8_t const> message, size_t n) -> SecureArray<aes_block_size>
{
    SecureArray<aes_block_size> X{};

    for (size_t i = 0; (i + 1) < n; ++i) {
        for (size_t j = 0; j < aes_block_size; ++j) {
            X[j] ^= message[(i * aes_block_size) + j];
        }
        encrypt_block(std::span<uint8_t, aes_block_size>(X));
    }
    return X;
}

/// @brief The last CMAC block M_last of a message (RFC 4493 step 4).
/// @param message Input data.
/// @param n Number of blocks in the message, counting a partial last block.
/// @param complete True when the last block is a whole block of message.
/// @param subkeys The cipher's CMAC subkeys.
/// @return The last block, padded if partial, XORed with K1 or K2.
inline auto cmac_last_block(std::span<uint8_t const> message, size_t n, bool complete, CmacSubkeys const& subkeys)
    -> SecureArray<aes_block_size>
{
    SecureArray<aes_block_size> last{};
    size_t const offset = (n - 1) * aes_block_size;
    size_t const remaining = message.size() - offset;

    if (remaining > 0) {
        statusbar::span_copy(std::span<uint8_t>(last).first(remaining), message.subspan(offset, remaining));
    }
    cmac_mask_last_block(last, remaining, complete, subkeys);
    return last;
}

/// @brief The CMAC tag of a message, in a buffer that zeroes itself (RFC 4493 / NIST SP 800-38B).
///
/// cmac_verify_core() compares this tag where it is, so a tag that is not
/// shown to the caller is never held in a plain array.
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param message Input data of arbitrary length (including empty).
/// @return 16-byte CMAC authentication tag.
template <typename EncryptFn>
auto cmac_secure_tag(EncryptFn& encrypt_block, std::span<uint8_t const> message) -> SecureArray<aes_block_size>
{
    auto const subkeys = cmac_subkeys(encrypt_block);

    size_t const n = message.empty() ? 1 : (message.size() + aes_block_size - 1) / aes_block_size;
    bool const complete = (!message.empty()) && ((message.size() % aes_block_size) == 0);

    auto X = cmac_chain(encrypt_block, message, n);
    cmac_final_block(encrypt_block, X, cmac_last_block(message, n, complete, subkeys));
    return X;
}

/// @brief Templated CMAC core computation (RFC 4493 / NIST SP 800-38B).
///
/// Computes the 16-byte CMAC tag over an arbitrary-length message using the
/// provided block cipher encryption function.
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param message Input data of arbitrary length (including empty).
/// @return 16-byte CMAC authentication tag.
template <typename EncryptFn>
auto cmac_core(EncryptFn encrypt_block, std::span<uint8_t const> message) -> std::array<uint8_t, aes_block_size>
{
    return cmac_secure_tag(encrypt_block, message);
}

/// @brief A message read with its last 16 bytes XORed with a mask, without a copy.
///
/// This is the "xorend" input of RFC 5297 Section 2.4.
struct XorendMessage
{
    std::span<uint8_t const> message;                  ///< The message; at least one block long.
    std::span<uint8_t const, aes_block_size> xor_end;  ///< Mask for the last 16 bytes.

    /// @brief The byte at @p pos, masked when it lies in the last 16 bytes.
    [[nodiscard]] auto byte(size_t pos) const -> uint8_t
    {
        size_t const xor_off = message.size() - aes_block_size;
        uint8_t byte = message[pos];
        if (pos >= xor_off) {
            byte ^= xor_end[pos - xor_off];
        }
        return byte;
    }

    /// @brief Number of blocks in the message, counting a partial last block.
    [[nodiscard]] auto block_count() const -> size_t { return (message.size() + aes_block_size - 1) / aes_block_size; }

    /// @brief True when the last block is a whole block of message.
    [[nodiscard]] auto last_block_is_complete() const -> bool { return ((message.size() % aes_block_size) == 0); }
};

/// @brief The CMAC chaining value over every block of a masked message but the last.
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param masked The message and the mask for its last 16 bytes.
/// @return X after all blocks but the last.
template <typename EncryptFn>
auto cmac_xorend_chain(EncryptFn& encrypt_block, XorendMessage const& masked) -> SecureArray<aes_block_size>
{
    SecureArray<aes_block_size> X{};

    for (size_t i = 0; (i + 1) < masked.block_count(); ++i) {
        for (size_t j = 0; j < aes_block_size; ++j) {
            X[j] ^= masked.byte((i * aes_block_size) + j);
        }
        encrypt_block(std::span<uint8_t, aes_block_size>(X));
    }
    return X;
}

/// @brief The last CMAC block M_last of a masked message.
/// @param masked The message and the mask for its last 16 bytes.
/// @param subkeys The cipher's CMAC subkeys.
/// @return The last block, padded if partial, XORed with K1 or K2.
inline auto cmac_xorend_last_block(XorendMessage const& masked, CmacSubkeys const& subkeys) -> SecureArray<aes_block_size>
{
    SecureArray<aes_block_size> last{};
    size_t const offset = (masked.block_count() - 1) * aes_block_size;
    size_t const remaining = masked.message.size() - offset;

    for (size_t j = 0; j < remaining; ++j) {
        last[j] = masked.byte(offset + j);
    }
    cmac_mask_last_block(last, remaining, masked.last_block_is_complete(), subkeys);
    return last;
}

/// @brief Templated CMAC-xorend computation (RFC 5297 Section 2.4 helper).
///
/// Computes CMAC over a modified message where the last 16 bytes are XORed
/// with @p xor_end during processing, avoiding a copy of the message.
/// Used by AES-SIV's S2V construction.
///
/// @pre message.size() >= 16. Returns a zero tag if this precondition is violated.
///
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param message Input data (must be >= 16 bytes).
/// @param xor_end 16-byte mask XORed into the last 16 bytes during processing.
/// @return 16-byte CMAC authentication tag, or all-zeros if message < 16 bytes.
template <typename EncryptFn>
auto cmac_xorend_core(EncryptFn encrypt_block, std::span<uint8_t const> message, std::span<uint8_t const, aes_block_size> xor_end)
    -> std::array<uint8_t, aes_block_size>
{
    if (message.size() < aes_block_size) {
        return {};
    }

    auto const subkeys = cmac_subkeys(encrypt_block);
    XorendMessage const masked{message, xor_end};

    auto X = cmac_xorend_chain(encrypt_block, masked);
    cmac_final_block(encrypt_block, X, cmac_xorend_last_block(masked, subkeys));
    return X;
}

/// @brief Templated CMAC tag verification with constant-time comparison.
///
/// The computed tag is held only in a buffer that zeroes itself, and is
/// compared there: until the comparison passes it is the valid tag of a
/// message whose sender did not show one.
/// @tparam EncryptFn Callable type with signature void(std::span<uint8_t, aes_block_size>).
/// @param encrypt_block AES block encryption function (encrypts in place).
/// @param message Input data that was authenticated.
/// @param expected_tag The 16-byte tag to verify against.
/// @return true if the computed CMAC tag matches @p expected_tag.
template <typename EncryptFn>
auto cmac_verify_core(
    EncryptFn encrypt_block, std::span<uint8_t const> message, std::span<uint8_t const, aes_block_size> expected_tag) -> bool
{
    auto const computed = cmac_secure_tag(encrypt_block, message);
    return constant_time_equal(
        std::span<uint8_t const, aes_block_size>{computed}, std::span<uint8_t const, aes_block_size>{expected_tag});
}

}  // namespace internal
}  // namespace statusbar::crypto
