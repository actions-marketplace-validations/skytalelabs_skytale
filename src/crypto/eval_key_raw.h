/*
 * The wire format of the computation keys a client uploads, and the one rotation
 * set it generates them for. No secret key material; the server parses these bytes.
 */
#pragma once

#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "openfhe.h"

#include "bit_pack.h"
using skytale_bits::pack_bits;

inline size_t packed_limb_bytes(uint32_t ringDim, uint8_t bits) {
    return ((size_t)ringDim * bits + 7) / 8;
}

// Header: [numKeys, numDigits, numLimbs, ringDim] (4 x uint64) + bitsPerLimb (numLimbs x uint8).
// Per key: [autoIdx(uint64), 0 for the multiplication key] + bVector + aVector, limbs bit-packed.

using EvalKeyMap = std::map<uint32_t, lbcrypto::EvalKey<lbcrypto::DCRTPoly>>;

inline std::string serializeEvalKeysRaw(const EvalKeyMap& keyMap) {
    if (keyMap.empty()) return {};
    auto& firstKey = keyMap.begin()->second;
    size_t numDigits = firstKey->GetBVector().size();
    size_t numLimbs = firstKey->GetBVector()[0].GetNumOfElements();
    uint32_t ringDim = firstKey->GetBVector()[0].GetRingDimension();
    size_t numKeys = keyMap.size();

    std::vector<uint8_t> bitsPerLimb(numLimbs);
    for (size_t l = 0; l < numLimbs; l++)
        bitsPerLimb[l] = (uint8_t)firstKey->GetBVector()[0]
            .GetElementAtIndex(l).GetModulus().GetLengthForBase(2);

    size_t packedBytesPerKey = 8; // autoIdx
    for (size_t l = 0; l < numLimbs; l++)
        packedBytesPerKey += 2 * numDigits * packed_limb_bytes(ringDim, bitsPerLimb[l]);

    size_t headerSize = 4 * sizeof(uint64_t) + numLimbs;
    size_t totalSize = headerSize + numKeys * packedBytesPerKey;
    std::string result(totalSize, '\0');

    uint64_t* hdr = reinterpret_cast<uint64_t*>(&result[0]);
    hdr[0] = numKeys; hdr[1] = numDigits; hdr[2] = numLimbs; hdr[3] = ringDim;
    std::memcpy(&result[32], bitsPerLimb.data(), numLimbs);

    char* ptr = &result[headerSize];
    for (auto& [autoIdx, ek] : keyMap) {
        *reinterpret_cast<uint64_t*>(ptr) = autoIdx;
        ptr += 8;
        const auto& bv = ek->GetBVector();
        const auto& av = ek->GetAVector();
        for (size_t d = 0; d < numDigits; ++d)
            for (size_t l = 0; l < numLimbs; ++l) {
                size_t pb = packed_limb_bytes(ringDim, bitsPerLimb[l]);
                pack_bits(reinterpret_cast<const uint64_t*>(
                    &bv[d].GetElementAtIndex(l)[0]), ringDim, bitsPerLimb[l],
                    reinterpret_cast<uint8_t*>(ptr));
                ptr += pb;
            }
        for (size_t d = 0; d < numDigits; ++d)
            for (size_t l = 0; l < numLimbs; ++l) {
                size_t pb = packed_limb_bytes(ringDim, bitsPerLimb[l]);
                pack_bits(reinterpret_cast<const uint64_t*>(
                    &av[d].GetElementAtIndex(l)[0]), ringDim, bitsPerLimb[l],
                    reinterpret_cast<uint8_t*>(ptr));
                ptr += pb;
            }
    }
    return result;
}

// The only rotation set a client uploads keys for: powers of two below slots.
inline std::vector<int32_t> selectRotationIndices(size_t slots) {
    std::vector<int32_t> rotations;
    for (size_t p = 1; p < slots; p *= 2) rotations.push_back(static_cast<int32_t>(p));
    return rotations;
}
