/*
 * Key custody: the one key pair a process holds, its load from disk, and the
 * computation keys the client uploads. Other code reaches it only through
 * the C entry points here and in encryption.h. The private context file is
 * encrypted at rest with AES-256-GCM under a device-bound key (device_key.h).
 */
#include "crypto_pack.h"
#include "crypto.h"
#include "encryption.h"
#include "eval_key_raw.h"
#include "device_key.h"
#include "keystore_secret.h"
#include "secret_wipe.h"

#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

using namespace lbcrypto;

static constexpr size_t RING_DIM = 8192;
/* [cc_size:u64, pk_size:u64, sk_size:u64] ahead of the three blobs. */
static constexpr size_t SIZE_HEADER_LEN = 24;

PrivateContext g_priv;
bool g_ready = false;

static std::string path_private_ctx(const std::string& data_dir) {
    return data_dir + "/private_ctx.bin";
}

std::vector<int32_t> get_rotation_indices() {
    return selectRotationIndices(RING_DIM / 2);
}

/* The public half of `priv` plus the computation keys just generated. */
PublicContext extract_pub(const PrivateContext& priv) {
    std::string tag = priv.publicKey->GetKeyTag();
    return PublicContext{priv.cc, priv.publicKey,
                         CryptoContextImpl<DCRTPoly>::GetEvalAutomorphismKeyMap(tag),
                         CryptoContextImpl<DCRTPoly>::GetEvalMultKeyVector(tag).at(0),
                         static_cast<uint32_t>(priv.cc->GetRingDimension())};
}

struct ContextParts {
    uint64_t cc_sz;
    uint64_t pk_sz;
    uint64_t sk_sz;
};

/* False when the size header overruns the file. Each part is bounded by the
 * file size first, so the sum cannot overflow. */
static bool read_part_sizes(const std::string& blob, ContextParts& parts) {
    if (blob.size() < SIZE_HEADER_LEN) return false;
    const char* p = blob.data();
    parts.cc_sz = *reinterpret_cast<const uint64_t*>(p);
    parts.pk_sz = *reinterpret_cast<const uint64_t*>(p + 8);
    parts.sk_sz = *reinterpret_cast<const uint64_t*>(p + 16);
    size_t file_sz = blob.size();
    return parts.cc_sz <= file_sz && parts.pk_sz <= file_sz &&
           parts.sk_sz <= file_sz &&
           SIZE_HEADER_LEN + parts.cc_sz + parts.pk_sz + parts.sk_sz <= file_sz;
}

template <typename Key>
static void deserialize_part(Key& key, const char* bytes, uint64_t len) {
    std::istringstream is(std::string(bytes, len), std::ios::binary);
    Serial::Deserialize(key, is, SerType::BINARY);
}

/* False when the bytes are not what this build serialized. */
static bool deserialize_context(const std::string& blob, PrivateContext& priv) {
    ContextParts parts;
    if (!read_part_sizes(blob, parts)) return false;
    const char* p = blob.data() + SIZE_HEADER_LEN;
    try {
        deserialize_part(priv.cc, p, parts.cc_sz);
        deserialize_part(priv.publicKey, p + parts.cc_sz, parts.pk_sz);
        deserialize_part(priv.secretKey, p + parts.cc_sz + parts.pk_sz,
                         parts.sk_sz);
    } catch (...) {
        return false;
    }
    return true;
}

LoadOutcome load_private_context(
    const std::string& path, const device_key::PrivateContextCipher& cipher,
    PrivateContext& priv) {
    std::string encrypted = device_key::readFile(path);
    if (encrypted.empty()) return LoadOutcome::Unreadable;

    std::string plaintext;
    /* The decrypted secret key is wiped on every exit, exceptions included. */
    WipedString wiped_plain(plaintext);
    auto result = cipher.decrypt(encrypted, plaintext);
    /* Only a lost keystore secret or a superseded format deletes the file.
     * A plaintext file (LEGACY_PLAINTEXT), a failed GCM tag (WRONG_DEVICE) or
     * an unavailable keystore leaves it in place. */
    if (result == device_key::DecryptResult::KEYSTORE_SECRET_LOST ||
        result == device_key::DecryptResult::SUPERSEDED) {
        unlink(path.c_str());
        return LoadOutcome::Regenerate;
    }
    if (result != device_key::DecryptResult::OK) return LoadOutcome::Unreadable;

    bool loaded = deserialize_context(plaintext, priv);
    /* Best effort: re-wrap a device-only file once the keystore holds a secret. */
    if (loaded && cipher.needsRewrap(encrypted))
        (void)device_key::encryptToFile(cipher, path, plaintext);
    if (!loaded) {
        /* Authenticated bytes this build cannot parse are safe to replace. */
        unlink(path.c_str());
        return LoadOutcome::Regenerate;
    }
    return LoadOutcome::Loaded;
}

extern "C" {

int skytale_crypto_ensure(const char* data_dir) {
    if (g_ready) return 0;

    std::string path = path_private_ctx(data_dir);
    struct stat st;
    if (stat(path.c_str(), &st) != 0)
        return skytale_crypto_setup(data_dir);

    PrivateContext priv;
    keystore::OsSecretStore store;
    LoadOutcome outcome = load_private_context(
        path, device_key::PrivateContextCipher(store, device_key::fallbackIdPathFor(path)),
        priv);
    if (outcome == LoadOutcome::Unreadable) return -2;
    if (outcome == LoadOutcome::Regenerate) return skytale_crypto_setup(data_dir);

    /* Computation keys are generated on demand at upload time. */
    g_priv = priv;
    g_ready = true;
    return 0;
}


}  /* extern "C" */

std::string ek_encode(const PublicContext& ctx, std::string* mult) {
    *mult = serializeEvalKeysRaw({{0u, ctx.multKey}});
    return serializeEvalKeysRaw(ctx.rotationKeys);
}
