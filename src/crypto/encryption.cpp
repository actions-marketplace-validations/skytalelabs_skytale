/*
 * Encryption, decryption and key generation.
 * The query plaintext reaches only OpenFHE Encrypt(); only the ciphertext leaves.
 * The secret key reaches only OpenFHE (computation-key generation and Decrypt)
 * and serialize_private_context, whose output is encrypted before it is written.
 */
#include "crypto.h"
#include "encryption.h"
#include "crypto_pack.h"
#include "ct_transport.h"
#include "ciphertext_seal.h"

#include <openssl/rand.h>
#include "device_key.h"
#include "secret_wipe.h"
#include "version.h"
#include "scheme/bfvrns/gen-cryptocontext-bfvrns.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>
#include <sys/stat.h>

using namespace lbcrypto;

static constexpr size_t RING_DIM = 8192;

/* Not exported, so no code outside this file can register bytes. */
static uint8_t g_seal_token[SEAL_TOKEN_LEN];

/* Arming is first-caller-wins, so it runs as a constructor before main().
 * No other code references seal_arm. Either failure aborts, since the
 * egress gate would otherwise be unarmed or held by other code. */
static void arm_seal_before_main() __attribute__((constructor));
static void arm_seal_before_main() {
    if (RAND_bytes(g_seal_token, SEAL_TOKEN_LEN) != 1) abort();
    if (!seal_arm(g_seal_token)) abort();
}

/* The BFV parameters. HEStd_128_classic makes OpenFHE reject any context
 * below 128-bit security; the HE Standard allows log2(Q.P) <= 218 at N=8192
 * and these sit at 120 bits: 3 limbs of
 * 30 bits. See SECURITY.md, 'Encryption parameters'. */
static PrivateContext generate_private_context() {
    CCParams<CryptoContextBFVRNS> params;
    params.SetRingDim(8192);
    params.SetMultiplicativeDepth(1);
    params.SetPlaintextModulus(65537);
    params.SetScalingModSize(30);
    // HYBRID switching keys over Q.P, P one prime of 30 bits.
    params.SetKeySwitchTechnique(HYBRID);
    params.SetNumLargeDigits(3);
    params.SetSecurityLevel(HEStd_128_classic);

    auto cc = GenCryptoContext(params);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);

    auto keys = cc->KeyGen();
    return PrivateContext{cc, keys.publicKey, keys.secretKey};
}

/* [cc_size:u64, pk_size:u64, sk_size:u64] then the three blobs. The only
 * serialization of the secret key; the caller encrypts it before writing. */
static std::string serialize_private_context(const PrivateContext& priv) {
    std::ostringstream cc_os(std::ios::binary);
    std::ostringstream pk_os(std::ios::binary);
    std::ostringstream sk_os(std::ios::binary);
    Serial::Serialize(priv.cc, cc_os, SerType::BINARY);
    Serial::Serialize(priv.publicKey, pk_os, SerType::BINARY);
    Serial::Serialize(priv.secretKey, sk_os, SerType::BINARY);
    std::string cc_d = cc_os.str(), pk_d = pk_os.str(), sk_d = sk_os.str();

    std::ostringstream out(std::ios::binary);
    uint64_t cc_sz = cc_d.size(), pk_sz = pk_d.size(), sk_sz = sk_d.size();
    out.write(reinterpret_cast<const char*>(&cc_sz), 8);
    out.write(reinterpret_cast<const char*>(&pk_sz), 8);
    out.write(reinterpret_cast<const char*>(&sk_sz), 8);
    out << cc_d << pk_d << sk_d;
    /* The caller wipes the returned blob; this frame wipes its own copy. */
    secret_wipe_string(sk_d);
    return out.str();
}

/* Writes the key pair encrypted under a device-bound key (device_key.h) to a
 * 0600 file; the serialized plaintext is wiped. */
static bool persist_private_context(const PrivateContext& priv,
                                    const std::string& path) {
    std::string plaintext = serialize_private_context(priv);
    WipedString wiped(plaintext);
    std::string encrypted;
    try {
        encrypted = device_key::encryptPrivateContext(
            plaintext, device_key::fallbackIdPathFor(path));
    } catch (...) {
        return false;
    }
    return device_key::writeEncryptedFile(path, encrypted);
}

extern "C" {

/* One msgpack entry: a fixstr key (<= 31 chars) and a bin8/16/32 value. */
static void mp_kv_bin(std::vector<uint8_t>& b, const char* key,
                      const uint8_t* val, size_t n) {
    size_t klen = std::strlen(key);
    b.push_back((uint8_t)(0xa0 | klen));
    b.insert(b.end(), key, key + klen);
    if (n <= 255) { b.push_back(0xc4); b.push_back((uint8_t)n); }
    else if (n <= 65535) { b.push_back(0xc5); b.push_back((uint8_t)(n >> 8)); b.push_back((uint8_t)n); }
    else { b.push_back(0xc6); b.push_back((uint8_t)(n >> 24)); b.push_back((uint8_t)(n >> 16));
           b.push_back((uint8_t)(n >> 8)); b.push_back((uint8_t)n); }
    b.insert(b.end(), val, val + n);
}

static void mp_kv_str(std::vector<uint8_t>& b, const char* key, const char* val) {
    size_t klen = std::strlen(key), vlen = std::strlen(val);
    b.push_back((uint8_t)(0xa0 | klen));
    b.insert(b.end(), key, key + klen);
    b.push_back((uint8_t)(0xa0 | vlen));
    b.insert(b.end(), val, val + vlen);
}

/* An unsigned value in msgpack's smallest encoding. */
static void mp_kv_uint(std::vector<uint8_t>& b, const char* key, unsigned v) {
    size_t klen = std::strlen(key);
    b.push_back((uint8_t)(0xa0 | klen));
    b.insert(b.end(), key, key + klen);
    if (v <= 0x7f) { b.push_back((uint8_t)v); }
    else if (v <= 0xff) { b.push_back(0xcc); b.push_back((uint8_t)v); }
    else if (v <= 0xffff) { b.push_back(0xcd); b.push_back((uint8_t)(v >> 8)); b.push_back((uint8_t)v); }
    else { b.push_back(0xce); b.push_back((uint8_t)(v >> 24)); b.push_back((uint8_t)(v >> 16));
           b.push_back((uint8_t)(v >> 8)); b.push_back((uint8_t)v); }
}

int skytale_crypto_setup(const char* data_dir) {
    PrivateContext priv = generate_private_context();
    if (!persist_private_context(priv, std::string(data_dir) + "/private_ctx.bin"))
        return -1;

    g_priv = priv;
    g_ready = true;

    return 0;
}

uint8_t* skytale_encrypt(const int64_t* plaintext, size_t len, size_t* out_len) {
    *out_len = 0;
    auto& ctx = g_priv;
    if (len != RING_DIM || !ctx.cc) return nullptr;

    /* The plaintext goes only to OpenFHE. */
    std::vector<int64_t> vec(plaintext, plaintext + len);
    Plaintext pt = ctx.cc->MakePackedPlaintext(vec);
    auto ct = ctx.cc->Encrypt(ctx.publicKey, pt);

    uint8_t* wire = ct_encode(ct, out_len);

    /* The egress sends only registered buffers (ciphertext_seal.h). */
    if (wire) seal_register(wire, *out_len, g_seal_token);
    return wire;
}

int skytale_decrypt(const uint8_t* ct_bytes, size_t ct_len,
                    int64_t* output, size_t out_len) {
    auto& ctx = g_priv;
    if (out_len != RING_DIM || !ctx.cc) return -1;

    Ciphertext<DCRTPoly> ct;
    int rc = ct_decode(ct_bytes, ct_len, ctx.cc, ctx.publicKey, ct);
    if (rc != 0) return rc;

    try {
        Plaintext pt;
        ctx.cc->Decrypt(ctx.secretKey, ct, &pt);
        auto vals = pt->GetPackedValue();
        size_t n = vals.size() < out_len ? vals.size() : out_len;
        for (size_t i = 0; i < n; i++)
            output[i] = vals[i];
        for (size_t i = n; i < out_len; i++)
            output[i] = 0;
    } catch (...) {
        return -3;
    }
    return 0;
}

/* The computation-key upload body. Keys are generated from the secret key,
 * serialized, and cleared, so they exist only in the returned buffer. */
uint8_t* skytale_serialize_eval_keys(size_t* out_len) {
    *out_len = 0;
    auto& priv = g_priv;
    if (!priv.cc) return nullptr;

    std::vector<int32_t> rot = get_rotation_indices();
    priv.cc->EvalMultKeyGen(priv.secretKey);
    priv.cc->EvalRotateKeyGen(priv.secretKey, rot);
    /* Sum keys land in the rotation key map. */
    priv.cc->EvalSumKeyGen(priv.secretKey, priv.publicKey);

    /* Both copies of the keys, OpenFHE's and `pub`'s, are cleared below. */
    PublicContext pub = extract_pub(priv);
    std::string pub_ctx = serializePublicContext(pub);
    std::string mk;
    std::string ek = ek_encode(pub, &mk);
    pub.rotationKeys.clear();
    clearEvalKeys();

    /* The exact wire body, registered as sent. No query, no secret key. */
    std::vector<uint8_t> body;
    body.push_back(0x86);  /* fixmap, 6 entries */
    /* The format version sits in the body so X-Keys-Hash covers it. */
    mp_kv_uint(body, "proto_major", SKYTALE_PROTOCOL_FMT_MAJOR);
    mp_kv_uint(body, "proto_minor", SKYTALE_PROTOCOL_FMT_MINOR);
    mp_kv_str(body, "scheme", "bfv");
    mp_kv_bin(body, "public_context", (const uint8_t*)pub_ctx.data(), pub_ctx.size());
    mp_kv_bin(body, "rotation_keys", (const uint8_t*)ek.data(), ek.size());
    mp_kv_bin(body, "multiplication_keys", (const uint8_t*)mk.data(), mk.size());

    auto* result = static_cast<uint8_t*>(malloc(body.size()));
    if (!result) return nullptr;
    std::memcpy(result, body.data(), body.size());
    *out_len = body.size();
    seal_register_public(result, body.size(), g_seal_token);
    return result;
}

}  /* extern "C" */
