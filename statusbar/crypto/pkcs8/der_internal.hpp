// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Shared DER (Distinguished Encoding Rules) parsing utilities
// for PKCS#8 and SPKI encoding/decoding.
// Not part of the public API.

#pragma once

#include "statusbar/buffer/span_utils.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace statusbar::crypto {
namespace internal {

// True when the first byte of a long-form DER length announces a byte count
// this reader does not take: none, more than two, or more than the data holds
// from pos on.
[[nodiscard]] inline auto der_long_length_header_is_invalid(size_t byte_count, size_t pos, size_t data_size) -> bool
{
    return (byte_count == 0) || (byte_count > 2) || ((pos + byte_count) > data_size);
}

// Read the n bytes of a long-form DER length at pos, advance pos. Returns
// SIZE_MAX on error.
[[nodiscard]] inline auto der_read_long_length(std::span<uint8_t const> data, size_t& pos, size_t n) -> size_t
{
    if (der_long_length_header_is_invalid(n, pos, data.size())) {
        return SIZE_MAX;
    }
    size_t const first_len_byte = data[pos];
    size_t len = 0;
    for (size_t i = 0; i < n; ++i) {
        len = (len << 8) | data[pos++];
    }
    // DER requires the minimal length encoding (unlike BER): the long form is
    // only permitted for len >= 0x80, and must carry no leading zero byte.
    // Reject 0x81 0x05 (fits short form) and 0x82 0x00 0x05 (leading zero).
    if ((len < 0x80) || (first_len_byte == 0x00)) {
        return SIZE_MAX;
    }
    return len;
}

// Read DER length at pos, advance pos. Returns SIZE_MAX on error.
[[nodiscard]] inline auto der_read_length(std::span<uint8_t const> data, size_t& pos) -> size_t
{
    if (pos >= data.size()) {
        return SIZE_MAX;
    }
    uint8_t const b = data[pos++];
    if (b < 0x80) {
        return static_cast<size_t>(b);
    }
    return der_read_long_length(data, pos, b & 0x7F);
}

// The take functions below each consume one piece of a DER encoding at pos.
// On success pos is just past the piece. On failure pos is not meaningful and
// the caller gives up on the whole encoding.

// Take one byte that must equal `expected`, such as a tag.
[[nodiscard]] inline auto der_take_byte(std::span<uint8_t const> data, size_t& pos, uint8_t expected) -> bool
{
    if ((pos >= data.size()) || (data[pos] != expected)) {
        return false;
    }
    ++pos;
    return true;
}

// Take a tag and its length. Gives the length of the contents, which fit in
// the data from pos on, or nothing on error.
[[nodiscard]] inline auto der_take_header(std::span<uint8_t const> data, size_t& pos, uint8_t tag) -> std::optional<size_t>
{
    if (!der_take_byte(data, pos, tag)) {
        return std::nullopt;
    }
    size_t const len = der_read_length(data, pos);
    if ((len == SIZE_MAX) || ((pos + len) > data.size())) {
        return std::nullopt;
    }
    return len;
}

// Take the tag and length of the outermost element, whose contents must end
// exactly where the data ends: no trailing data.
[[nodiscard]] inline auto der_take_outer_header(std::span<uint8_t const> data, size_t& pos, uint8_t tag) -> bool
{
    if (!der_take_byte(data, pos, tag)) {
        return false;
    }
    size_t const len = der_read_length(data, pos);
    return (len != SIZE_MAX) && ((pos + len) == data.size());
}

// Take bytes that must equal `expected` exactly, such as an encoded
// AlgorithmIdentifier.
[[nodiscard]] inline auto der_take_exact(std::span<uint8_t const> data, size_t& pos, std::span<uint8_t const> expected) -> bool
{
    if ((pos + expected.size()) > data.size()) {
        return false;
    }
    if (!statusbar::span_compare(data.subspan(pos, expected.size()), expected)) {
        return false;
    }
    pos += expected.size();
    return true;
}

// True when a BIT STRING's length is unusable: unreadable, shorter than
// min_len, or longer than the data holds from pos on.
[[nodiscard]] inline auto der_bit_string_length_is_invalid(size_t len, size_t min_len, size_t pos, size_t data_size) -> bool
{
    return (len == SIZE_MAX) || (len < min_len) || ((pos + len) > data_size);
}

// Take a BIT STRING's tag, its length of at least min_len, and its leading
// "unused bits" byte, which must be zero.
[[nodiscard]] inline auto der_take_bit_string_header(std::span<uint8_t const> data, size_t& pos, size_t min_len) -> bool
{
    if (!der_take_byte(data, pos, 0x03)) {
        return false;
    }
    size_t const len = der_read_length(data, pos);
    if (der_bit_string_length_is_invalid(len, min_len, pos, data.size())) {
        return false;
    }
    return der_take_byte(data, pos, 0x00);
}

// True when a one-byte INTEGER (tag 0x02, length 1, one value byte) is
// encoded at pos.
[[nodiscard]] inline auto der_has_one_byte_integer(std::span<uint8_t const> data, size_t pos) -> bool
{
    return ((pos + 3) <= data.size()) && (data[pos] == 0x02) && (data[pos + 1] == 0x01);
}

// Take a one-byte INTEGER, such as a version. Gives its value, or nothing on
// error.
[[nodiscard]] inline auto der_take_one_byte_integer(std::span<uint8_t const> data, size_t& pos) -> std::optional<uint8_t>
{
    if (!der_has_one_byte_integer(data, pos)) {
        return std::nullopt;
    }
    uint8_t const value = data[pos + 2];
    pos += 3;
    return value;
}

// Take a one-byte INTEGER whose value must lie in [min, max], such as a
// version this reader accepts. False when no such INTEGER is at pos or its
// value is out of the range.
[[nodiscard]] inline auto der_take_one_byte_integer_in(std::span<uint8_t const> data, size_t& pos, uint8_t min, uint8_t max) -> bool
{
    auto const value = der_take_one_byte_integer(data, pos);
    return value.has_value() && ((*value) >= min) && ((*value) <= max);
}

}  // namespace internal
}  // namespace statusbar::crypto
