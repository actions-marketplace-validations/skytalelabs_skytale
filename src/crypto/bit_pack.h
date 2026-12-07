/*
 * N-bit little-endian packing of OpenFHE polynomial coefficients, for the
 * ciphertext and key transport. Value i starts at bit i*bits, least significant bit
 * first. Both loops move at most a byte at a time, so no width in 1..64 can
 * overflow a 64-bit accumulator.
 */
#ifndef SKYTALE_BIT_PACK_H
#define SKYTALE_BIT_PACK_H

#include <cstddef>
#include <cstdint>
#include <stdexcept>

namespace skytale_bits {

inline uint64_t bit_mask(uint8_t bits) {
    return (bits >= 64) ? ~0ULL : ((1ULL << bits) - 1);
}

/* The width arrives from the wire: check it before deriving any size. A
 * 0-bit field carries no data, and a width over 64 shifts by 64 or more. */
inline bool width_supported(uint8_t bits) { return bits >= 1 && bits <= 64; }

/* Each value goes in as chunks of at most 8 bits, so widths over 57 keep
 * their top bits. */
inline void pack_bits(const uint64_t* vals, size_t count, uint8_t bits, uint8_t* out) {
    const uint64_t mask = bit_mask(bits);
    unsigned buf = 0;
    unsigned filled = 0;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        uint64_t v = vals[i] & mask;
        for (unsigned left = bits; left > 0;) {
            unsigned take = 8 - filled;
            if (take > left) take = left;
            buf |= (unsigned)(v & ((1ULL << take) - 1)) << filled;
            v >>= take;
            filled += take;
            left -= take;
            if (filled == 8) {
                out[pos++] = (uint8_t)buf;
                buf = 0;
                filled = 0;
            }
        }
    }
    if (filled > 0) out[pos] = (uint8_t)buf;
}

/* Each value is gathered from its own bit offset, so widths over 57 fit. */
inline void unpack_bits(const uint8_t* in, size_t input_size, size_t count,
                        uint8_t bits, uint64_t* out) {
    const uint64_t mask = bit_mask(bits);
    const unsigned width = bits;
    for (size_t i = 0; i < count; i++) {
        const size_t offset = i * (size_t)width;
        size_t pos = offset / 8;
        const unsigned lead = (unsigned)(offset % 8);
        if ((offset + width + 7) / 8 > input_size)
            throw std::runtime_error("truncated ciphertext: read past buffer");
        /* The loop stops once `width` bits are in, so no shift reaches 64. */
        uint64_t v = (uint64_t)in[pos++] >> lead;
        for (unsigned got = 8 - lead; got < width; got += 8)
            v |= (uint64_t)in[pos++] << got;
        out[i] = v & mask;
    }
}

}  // namespace skytale_bits

#endif  // SKYTALE_BIT_PACK_H
