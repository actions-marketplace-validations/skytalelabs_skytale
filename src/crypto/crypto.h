/*
 * skytale_encrypt() wraps OpenFHE Encrypt(publicKey, plaintext) and
 * skytale_decrypt() wraps Decrypt(secretKey, ciphertext). The secret key is
 * serialized only into the private context file, encrypted under a
 * device-bound key. PublicContext has no secret key field, so no upload can carry it.
 */
#pragma once

#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <cstring>

#include "openfhe.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/bfvrns/bfvrns-ser.h"

struct PrivateContext {
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> publicKey;
    lbcrypto::PrivateKey<lbcrypto::DCRTPoly> secretKey;
};

struct PublicContext {
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc;
    lbcrypto::PublicKey<lbcrypto::DCRTPoly> publicKey;
    std::map<uint32_t, lbcrypto::EvalKey<lbcrypto::DCRTPoly>> rotationKeys;
    lbcrypto::EvalKey<lbcrypto::DCRTPoly> multKey;
    uint32_t ringDim = 0;
};

/* The one key pair a process holds. Only skytale_crypto_ensure and
 * skytale_crypto_setup assign it. */
extern PrivateContext g_priv;
extern bool g_ready;

inline std::string serializePublicContext(const PublicContext& ctx) {
    std::ostringstream os(std::ios::binary);
    lbcrypto::Serial::Serialize(ctx.cc, os, lbcrypto::SerType::BINARY);
    lbcrypto::Serial::Serialize(ctx.publicKey, os, lbcrypto::SerType::BINARY);
    return os.str();
}

inline void clearEvalKeys() {
    /* Computation keys are needed only for the upload. The caller clears
     * its own copy in PublicContext::rotationKeys. */
    lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::ClearEvalMultKeys();
    lbcrypto::CryptoContextImpl<lbcrypto::DCRTPoly>::ClearEvalAutomorphismKeys();
}
