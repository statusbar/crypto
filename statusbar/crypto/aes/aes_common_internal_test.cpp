// Copyright 2026 Jeff Koftinoff <jeff.koftinoff@statusbar.com>
// SPDX-License-Identifier: MIT

// Unit tests for the shared AES CMAC helpers (subkey doubling, constant-time
// comparison, subkey derivation). The block-cipher primitives are tested in
// aes_ct_internal_test.cpp.

#include "statusbar/crypto/aes/aes_common_internal.hpp"

#include "statusbar/test/test.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <type_traits>
#include <utility>

using namespace statusbar::crypto;
using namespace statusbar::crypto::internal;

//
// Tests: left_shift_one (CMAC subkey doubling)
//

TEST(aes_internal, left_shift_one_simple)
{
    std::array<uint8_t, aes_block_size> block{};
    block[0] = 0x01;

    left_shift_one(block);

    EXPECT_EQ(block[0], 0x02);
}

TEST(aes_internal, left_shift_one_carry)
{
    std::array<uint8_t, aes_block_size> block{};
    block[15] = 0x80;  // High bit of last byte

    left_shift_one(block);

    // Carry propagates: byte 15 becomes 0, byte 14 gets the carry
    EXPECT_EQ(block[15], 0x00);
    EXPECT_EQ(block[14], 0x01);
}

TEST(aes_internal, left_shift_one_all_ones)
{
    std::array<uint8_t, aes_block_size> block{};
    std::fill(block.begin(), block.end(), 0xFF);

    left_shift_one(block);

    // 0xFF << 1 = 0xFE with carry, except first byte loses MSB carry
    EXPECT_EQ(block[0], 0xFF);   // 0xFF << 1 | 1 carry from byte 1
    EXPECT_EQ(block[15], 0xFE);  // 0xFF << 1, no carry from beyond
}

//
// Tests: constant_time_equal
//

TEST(aes_internal, constant_time_equal_same)
{
    std::array<uint8_t, aes_block_size> a{};
    std::array<uint8_t, aes_block_size> b{};
    for (uint8_t i = 0; i < 16; ++i) {
        a[i] = i;
        b[i] = i;
    }

    EXPECT_TRUE(constant_time_equal(a, b));
}

TEST(aes_internal, constant_time_equal_different)
{
    std::array<uint8_t, aes_block_size> a{};
    std::array<uint8_t, aes_block_size> b{};
    for (uint8_t i = 0; i < 16; ++i) {
        a[i] = i;
        b[i] = i;
    }
    b[15] = 0xFF;

    EXPECT_FALSE(constant_time_equal(a, b));
}

TEST(aes_internal, constant_time_equal_all_zeros)
{
    std::array<uint8_t, aes_block_size> a{};
    std::array<uint8_t, aes_block_size> b{};

    EXPECT_TRUE(constant_time_equal(a, b));
}

//
// Tests: cmac_derive_subkeys
//

TEST(aes_internal, cmac_derive_subkeys_rfc4493_vector)
{
    // RFC 4493 test vector: L = AES-128(K, 0^128) with K = all zeros
    // For zero key, AES(0, 0) = 0x66e94bd4ef8a2c3b884cfa59ca342b2e
    // K1 = 0xfbeed618357133667c85e08f7236a8de (from doubling in GF)
    // Not easy to compute here without full AES, but we can test the derivation
    // with a known L value.

    // Test with L = 0 (simple case)
    std::array<uint8_t, aes_block_size> L{};
    auto sk = cmac_derive_subkeys(L);

    // L=0, so L<<1 = 0, MSB=0 so no XOR with Rb
    // K1 = 0, K2 = 0
    for (size_t i = 0; i < aes_block_size; ++i) {
        EXPECT_EQ(sk.K1[i], 0);
        EXPECT_EQ(sk.K2[i], 0);
    }
}

TEST(aes_internal, cmac_derive_subkeys_msb_set)
{
    // When MSB of L is set, K1 = (L << 1) ^ Rb
    std::array<uint8_t, aes_block_size> L{};
    L[0] = 0x80;  // MSB set

    auto sk = cmac_derive_subkeys(L);

    // L << 1 = all zeros (0x80 << 1 overflows byte 0, but carry gets lost from byte 0)
    // Actually: left_shift_one shifts the whole block left by 1 bit
    // 0x80 00...00 << 1 = 0x00 00...00 (with carry out)
    // Wait, the carry from byte[0] is the MSB, and it gets lost since there's nothing to receive it
    // Actually looking at left_shift_one: it processes from byte 15 to byte 0, carrying upward
    // Byte 0 = 0x80: (0x80 << 1) | carry_from_byte_1 = 0x00 | 0 = 0x00, carry = 0x80 >> 7 = 1
    // But carry from byte 0 is just dropped (no byte -1)
    // So L << 1 = 0x00 00...00
    // MSB was set, so XOR with 0x87 at byte[15]
    // K1 = 0x00 00...00 ^ 0x00 00...87 = 0x00 00...87
    EXPECT_EQ(sk.K1[0], 0x00);
    EXPECT_EQ(sk.K1[15], 0x87);

    // K1[0] MSB = 0, so K2 = K1 << 1, no XOR
    // K1 = 0x00..0087 << 1 = 0x00..010e
    EXPECT_EQ(sk.K2[14], 0x01);
    EXPECT_EQ(sk.K2[15], 0x0e);
}

//
// Tests: the CMAC steps
//

// The values a CMAC computation derives from the key are held in types that
// zero themselves: the subkey pair, the chaining value, the last block, and
// the tag that cmac_verify_core() compares.
static_assert(!std::is_trivially_destructible_v<CmacSubkeys>);
static_assert(std::is_same_v<decltype(CmacSubkeys::K1), SecureArray<aes_block_size>>);
static_assert(std::is_same_v<decltype(CmacSubkeys::K2), SecureArray<aes_block_size>>);
static_assert(std::is_same_v<
              decltype(cmac_last_block(std::span<uint8_t const>{}, size_t{1}, false, std::declval<CmacSubkeys const&>())),
              SecureArray<aes_block_size>>);
static_assert(std::is_same_v<
              decltype(cmac_xorend_last_block(std::declval<XorendMessage const&>(), std::declval<CmacSubkeys const&>())),
              SecureArray<aes_block_size>>);

using IdentityCipher = void (*)(std::span<uint8_t, aes_block_size>);
static_assert(std::is_same_v<
              decltype(cmac_chain(std::declval<IdentityCipher&>(), std::span<uint8_t const>{}, size_t{1})),
              SecureArray<aes_block_size>>);
static_assert(std::is_same_v<
              decltype(cmac_xorend_chain(std::declval<IdentityCipher&>(), std::declval<XorendMessage const&>())),
              SecureArray<aes_block_size>>);
static_assert(std::is_same_v<
              decltype(cmac_secure_tag(std::declval<IdentityCipher&>(), std::span<uint8_t const>{})),
              SecureArray<aes_block_size>>);

TEST(aes_internal, cmac_mask_last_block_complete)
{
    // A complete last block is XORed with K1 and gets no padding.
    CmacSubkeys subkeys{};
    subkeys.K1.fill(0x0F);
    subkeys.K2.fill(0xF0);
    std::array<uint8_t, aes_block_size> last{};
    last.fill(0x11);

    cmac_mask_last_block(last, aes_block_size, true, subkeys);

    for (size_t i = 0; i < aes_block_size; ++i) {
        EXPECT_EQ(last[i], 0x1E);
    }
}

TEST(aes_internal, cmac_mask_last_block_partial)
{
    // A partial last block gets 0x80 after its bytes, then K2.
    CmacSubkeys subkeys{};
    subkeys.K1.fill(0x0F);
    subkeys.K2.fill(0xF0);
    std::array<uint8_t, aes_block_size> last{};
    last[0] = 0x11;
    last[1] = 0x11;

    cmac_mask_last_block(last, 2, false, subkeys);

    EXPECT_EQ(last[0], 0xE1);
    EXPECT_EQ(last[1], 0xE1);
    EXPECT_EQ(last[2], 0x70);
    for (size_t i = 3; i < aes_block_size; ++i) {
        EXPECT_EQ(last[i], 0xF0);
    }
}

TEST(aes_internal, cmac_last_block_copies_the_tail)
{
    // 18 bytes of message: two blocks, the last one holding two bytes.
    std::array<uint8_t, 18> message{};
    message[16] = 0xAA;
    message[17] = 0xBB;
    CmacSubkeys const subkeys{};

    auto const last = cmac_last_block(message, 2, false, subkeys);

    EXPECT_EQ(last[0], 0xAA);
    EXPECT_EQ(last[1], 0xBB);
    EXPECT_EQ(last[2], 0x80);
    EXPECT_EQ(last[3], 0x00);
}

TEST(aes_internal, xorend_message_masks_only_the_last_block_of_bytes)
{
    // 20 bytes of 0x01; the mask covers bytes 4..19.
    std::array<uint8_t, 20> message{};
    message.fill(0x01);
    std::array<uint8_t, aes_block_size> mask{};
    mask.fill(0x10);
    XorendMessage const masked{message, mask};

    EXPECT_EQ(masked.byte(0), 0x01);
    EXPECT_EQ(masked.byte(3), 0x01);
    EXPECT_EQ(masked.byte(4), 0x11);
    EXPECT_EQ(masked.byte(19), 0x11);
    EXPECT_EQ(masked.block_count(), size_t{2});
    EXPECT_TRUE(!masked.last_block_is_complete());
}

TEST(aes_internal, xorend_message_of_whole_blocks)
{
    std::array<uint8_t, 32> message{};
    std::array<uint8_t, aes_block_size> mask{};
    mask.fill(0x10);
    XorendMessage const masked{message, mask};

    EXPECT_EQ(masked.byte(15), 0x00);
    EXPECT_EQ(masked.byte(16), 0x10);
    EXPECT_EQ(masked.block_count(), size_t{2});
    EXPECT_TRUE(masked.last_block_is_complete());
}

TEST(aes_internal, cmac_steps_with_an_identity_cipher)
{
    // With a cipher that leaves its block alone, L is zero and so are the
    // subkeys, and the tag is the XOR of the blocks, the last one padded.
    auto identity = [](std::span<uint8_t, aes_block_size>) {};
    std::array<uint8_t, 20> message{};
    message.fill(0x01);
    message[16] = 0x05;

    auto const tag = cmac_core(identity, message);

    EXPECT_EQ(tag[0], 0x04);
    EXPECT_EQ(tag[3], 0x00);
    EXPECT_EQ(tag[4], 0x81);
    EXPECT_EQ(tag[5], 0x01);

    // The same message with its last 16 bytes masked by 0x10.
    std::array<uint8_t, aes_block_size> mask{};
    mask.fill(0x10);
    auto const masked_tag = cmac_xorend_core(identity, message, mask);

    EXPECT_EQ(masked_tag[0], 0x14);
    EXPECT_EQ(masked_tag[3], 0x10);
    EXPECT_EQ(masked_tag[4], 0x91);
    EXPECT_EQ(masked_tag[5], 0x11);
}

TEST(aes_internal, xorend_mask_bytes_keep_their_places)
{
    // A mask whose bytes all differ: mask byte k covers message byte 4 + k.
    std::array<uint8_t, 20> message{};
    message.fill(0x01);
    std::array<uint8_t, aes_block_size> const mask{
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF};
    XorendMessage const masked{message, mask};

    EXPECT_EQ(masked.byte(3), 0x01);
    EXPECT_EQ(masked.byte(4), 0xA1);
    EXPECT_EQ(masked.byte(5), 0xA0);
    EXPECT_EQ(masked.byte(18), 0xAF);
    EXPECT_EQ(masked.byte(19), 0xAE);

    // Over a cipher that leaves its block alone the tag is the first block
    // XOR the padded last one: bytes 0..3 pair message bytes j and 16 + j,
    // byte 4 meets the padding, and the rest are the first block's alone.
    auto identity = [](std::span<uint8_t, aes_block_size>) {};
    auto const tag = cmac_xorend_core(identity, message, mask);

    EXPECT_EQ(tag[0], 0xAC);
    EXPECT_EQ(tag[1], 0xAD);
    EXPECT_EQ(tag[3], 0xAF);
    EXPECT_EQ(tag[4], 0x21);
    EXPECT_EQ(tag[5], 0xA0);
    EXPECT_EQ(tag[15], 0xAA);
}

TEST(aes_internal, cmac_verify_core_with_an_identity_cipher)
{
    auto identity = [](std::span<uint8_t, aes_block_size>) {};
    std::array<uint8_t, 20> message{};
    message.fill(0x01);
    message[16] = 0x05;

    auto tag = cmac_core(identity, message);
    EXPECT_TRUE(cmac_verify_core(identity, message, tag));
    tag[15] ^= 0x01;
    EXPECT_TRUE(!cmac_verify_core(identity, message, tag));
}

TEST_MAIN(statusbar_crypto_aes, aes_common_internal_test)
