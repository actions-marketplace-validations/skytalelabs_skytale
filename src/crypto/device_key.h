/*
 * At-rest encryption of the FHE private context (the secret key): AES-256-GCM
 * under a PBKDF2-HMAC-SHA384 key, random salt and IV per write. See SECURITY.md.
 */

#pragma once

#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <stdexcept>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>

#include "keystore_secret.h"

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#endif

namespace device_key {

// v4: [magic:4][version:1][mode:1][salt:16][iv:12][tag:16][ciphertext:N]. v3 reads as
// SUPERSEDED (same layout, SHA-256 derivation); any other version as CORRUPTED.
static constexpr uint8_t MAGIC[4] = {'S', 'K', 'E', 'K'};  // Skytale Encrypted Key
static constexpr uint8_t FORMAT_VERSION = 4;
static constexpr uint8_t SUPERSEDED_VERSION = 3;
static constexpr size_t SALT_LEN = 16;
static constexpr size_t IV_LEN = 12;   // GCM standard
static constexpr size_t TAG_LEN = 16;  // GCM tag
static constexpr size_t FIELDS_LEN = SALT_LEN + IV_LEN + TAG_LEN;
static constexpr size_t HEADER_LEN = 4 + 1 + 1 + FIELDS_LEN;   // 50 bytes
static constexpr int PBKDF2_ITERATIONS = 100000;
static constexpr size_t KEY_LEN = 32;  // AES-256
static constexpr size_t MIX_LEN = 48;  // HMAC-SHA384 output

// Which inputs produced the file's key (byte 5). DEVICE_ONLY stops a copied
// file decrypting elsewhere; only its 0600 mode guards against a local reader.
enum class KeyMode : uint8_t {
    DEVICE_ONLY = 0,  // device id alone, used when no keystore answers
    KEYSTORE = 1,     // HMAC-SHA384(keystore secret, device id)
};

enum class DecryptResult {
    OK,
    WRONG_DEVICE,      // GCM tag failed: wrong key inputs or tampered bytes
    CORRUPTED,         // unknown version or mode, or a short header
    LEGACY_PLAINTEXT,  // unencrypted file
    // Written by a release that derived its key with SHA-256: regenerate.
    SUPERSEDED,
    // The keystore answered without our secret: unrecoverable, regenerate.
    KEYSTORE_SECRET_LOST,
    // No keystore answered. Transient, so the caller must not delete the file.
    KEYSTORE_UNAVAILABLE,
    IO_ERROR
};

// The first line of `path`, trailing whitespace removed; empty if absent.
inline std::string readIdLine(const std::string& path) {
    std::ifstream f(path);
    std::string id;
    std::getline(f, id);
    while (!id.empty() && (id.back() == '\n' || id.back() == '\r' || id.back() == ' ')) {
        id.pop_back();
    }
    return id;
}

/* A random id created once at `path` (0600, O_EXCL so racing writers agree).
 * It sits beside the key file, so it binds against a copy of that file alone. */
inline std::string createFallbackId(const std::string& path) {
    uint8_t raw[16];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }
    std::string id = keystore::toHex(raw, sizeof(raw));
    int fd = open(path.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) {
        std::string existing = readIdLine(path);
        if (existing.empty()) throw std::runtime_error("Cannot create " + path);
        return existing;
    }
    bool ok = write(fd, id.data(), id.size()) == static_cast<ssize_t>(id.size());
    close(fd);
    if (!ok) {
        unlink(path.c_str());
        throw std::runtime_error("Cannot write " + path);
    }
    return id;
}

inline std::string fallbackIdPathFor(const std::string& keyFilePath) {
    size_t slash = keyFilePath.rfind('/');
    std::string dir = slash == std::string::npos ? "." : keyFilePath.substr(0, slash);
    return dir + "/device_id";
}

/* An existing fallback id, else the first non-empty id among `sources`, else
 * a new fallback id (only when `create` is set, never on a read). */
inline std::string machineId(const std::vector<std::string>& sources,
                             const std::string& fallbackPath, bool create) {
    if (!fallbackPath.empty()) {
        std::string kept = readIdLine(fallbackPath);
        if (!kept.empty()) return kept;
    }
    for (const std::string& source : sources) {
        std::string id = readIdLine(source);
        if (!id.empty()) return id;
    }
    if (create && !fallbackPath.empty()) return createFallbackId(fallbackPath);
    throw std::runtime_error("no machine id: /etc/machine-id is missing or empty");
}

// macOS: IOPlatformUUID. Linux: /etc/machine-id, D-Bus's copy, or the fallback id.
inline std::string getDeviceId(const std::string& fallbackPath = "",
                               bool create = false) {
#ifdef __APPLE__
    (void)fallbackPath;
    (void)create;
    std::string result;
    io_service_t platformExpert = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOPlatformExpertDevice"));
    if (platformExpert) {
        CFTypeRef serialRef = IORegistryEntryCreateCFProperty(
            platformExpert,
            CFSTR("IOPlatformUUID"),
            kCFAllocatorDefault, 0);
        if (serialRef) {
            char buf[256];
            if (CFStringGetCString((CFStringRef)serialRef, buf, sizeof(buf),
                                    kCFStringEncodingUTF8)) {
                result = buf;
            }
            CFRelease(serialRef);
        }
        IOObjectRelease(platformExpert);
    }
    if (result.empty()) {
        throw std::runtime_error("Failed to get IOPlatformUUID");
    }
    return result;
#else
    return machineId({"/etc/machine-id", "/var/lib/dbus/machine-id"},
                     fallbackPath, create);
#endif
}

inline void stretch(const char* secret, size_t len, const uint8_t* salt,
                    uint8_t* keyOut) {
    if (PKCS5_PBKDF2_HMAC(secret, static_cast<int>(len), salt, SALT_LEN,
                          PBKDF2_ITERATIONS, EVP_sha384(), KEY_LEN,
                          keyOut) != 1) {
        throw std::runtime_error("PBKDF2 key derivation failed");
    }
}

/* An empty `secretHex` is DEVICE_ONLY mode: the device id is stretched
 * directly. */
inline void deriveKey(const std::string& deviceId,
                      const std::string& secretHex, const uint8_t* salt,
                      uint8_t* keyOut) {
    if (secretHex.empty()) {
        stretch(deviceId.data(), deviceId.size(), salt, keyOut);
        return;
    }
    uint8_t mixed[MIX_LEN];
    unsigned int mixedLen = 0;
    if (!HMAC(EVP_sha384(), secretHex.data(),
              static_cast<int>(secretHex.size()),
              reinterpret_cast<const uint8_t*>(deviceId.data()),
              deviceId.size(), mixed, &mixedLen) ||
        mixedLen != MIX_LEN) {
        OPENSSL_cleanse(mixed, MIX_LEN);
        throw std::runtime_error("HMAC key mixing failed");
    }
    stretch(reinterpret_cast<const char*>(mixed), MIX_LEN, salt, keyOut);
    OPENSSL_cleanse(mixed, MIX_LEN);
}

namespace detail {

class CipherCtx {
public:
    CipherCtx() : ctx_(EVP_CIPHER_CTX_new()) {
        if (!ctx_) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    }
    ~CipherCtx() { EVP_CIPHER_CTX_free(ctx_); }
    CipherCtx(const CipherCtx&) = delete;
    CipherCtx& operator=(const CipherCtx&) = delete;
    EVP_CIPHER_CTX* get() const { return ctx_; }

private:
    EVP_CIPHER_CTX* ctx_;
};

}  // namespace detail

/* Appends the ciphertext to `out`; writes the tag to `tagOut`. */
inline void gcmEncrypt(const uint8_t* key, const uint8_t* iv,
                       const std::string& plaintext, std::string& out,
                       uint8_t* tagOut) {
    detail::CipherCtx ctx;
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                           nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, IV_LEN,
                            nullptr) != 1 ||
        EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
        throw std::runtime_error("EVP_EncryptInit_ex failed");
    }

    std::vector<uint8_t> buf(plaintext.size() + EVP_MAX_BLOCK_LENGTH);
    int outlen = 0;
    if (EVP_EncryptUpdate(ctx.get(), buf.data(), &outlen,
                          reinterpret_cast<const uint8_t*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
        throw std::runtime_error("EVP_EncryptUpdate failed");
    }
    int total = outlen;
    if (EVP_EncryptFinal_ex(ctx.get(), buf.data() + total, &outlen) != 1) {
        throw std::runtime_error("EVP_EncryptFinal_ex failed");
    }
    total += outlen;
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, TAG_LEN,
                            tagOut) != 1) {
        throw std::runtime_error("EVP_CTRL_GCM_GET_TAG failed");
    }
    out.append(reinterpret_cast<const char*>(buf.data()),
               static_cast<size_t>(total));
}

/* False when the tag does not verify. */
inline bool gcmDecrypt(const uint8_t* key, const uint8_t* iv,
                       const uint8_t* tag, const uint8_t* ciphertext,
                       size_t cipherlen, std::string& out) {
    detail::CipherCtx ctx;
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                           nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, IV_LEN,
                            nullptr) != 1 ||
        EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
        throw std::runtime_error("EVP_DecryptInit_ex failed");
    }

    std::vector<uint8_t> buf(cipherlen + EVP_MAX_BLOCK_LENGTH);
    int outlen = 0;
    bool ok = EVP_DecryptUpdate(ctx.get(), buf.data(), &outlen, ciphertext,
                                static_cast<int>(cipherlen)) == 1;
    int total = outlen;
    // The tag is const for verification; the API takes it non-const.
    uint8_t tagCopy[TAG_LEN];
    std::memcpy(tagCopy, tag, TAG_LEN);
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, TAG_LEN,
                                   tagCopy) == 1;
    ok = ok && EVP_DecryptFinal_ex(ctx.get(), buf.data() + total,
                                   &outlen) == 1;
    if (ok) {
        total += outlen;
        out.assign(reinterpret_cast<char*>(buf.data()),
                   static_cast<size_t>(total));
    }
    OPENSSL_cleanse(buf.data(), buf.size());
    return ok;
}

/* The magic and a version byte mark an encrypted file, which decrypt then
 * reads as CORRUPTED when its header is unknown or short. */
inline bool isEncrypted(const std::string& data) {
    if (data.size() <= sizeof(MAGIC)) return false;
    return std::memcmp(data.data(), MAGIC, 4) == 0;
}

/* The pointers alias the blob, which must outlive it. */
struct BlobHeader {
    KeyMode mode = KeyMode::DEVICE_ONLY;
    const uint8_t* salt = nullptr;
    const uint8_t* iv = nullptr;
    const uint8_t* tag = nullptr;
    const uint8_t* ciphertext = nullptr;
    size_t cipherlen = 0;
};

/* False on an unknown version or mode, or a blob shorter than its header. */
inline bool parseHeader(const std::string& blob, BlobHeader& out) {
    if (blob.size() < HEADER_LEN) return false;
    const uint8_t* p = reinterpret_cast<const uint8_t*>(blob.data());
    if (p[4] != FORMAT_VERSION) return false;
    if (p[5] > static_cast<uint8_t>(KeyMode::KEYSTORE)) return false;
    out.mode = static_cast<KeyMode>(p[5]);
    const uint8_t* fields = p + HEADER_LEN - FIELDS_LEN;
    out.salt = fields;
    out.iv = fields + SALT_LEN;
    out.tag = fields + SALT_LEN + IV_LEN;
    out.ciphertext = p + HEADER_LEN;
    out.cipherlen = blob.size() - HEADER_LEN;
    return true;
}

class PrivateContextCipher {
public:
    /* `fallbackIdPath` holds the random id of a host with no machine id. */
    explicit PrivateContextCipher(const keystore::SecretStore& store,
                                  std::string fallbackIdPath = "")
        : store_(store), fallbackIdPath_(std::move(fallbackIdPath)) {}

    std::string encrypt(const std::string& plaintext) const;
    // `out` is empty on every error.
    DecryptResult decrypt(const std::string& blob, std::string& out) const;
    /* True when `blob` was wrapped without a keystore secret and the keystore
     * can supply one now (minting it if needed), so a rewrite gains KEYSTORE mode. */
    bool needsRewrap(const std::string& blob) const;

private:
    const keystore::SecretStore& store_;
    std::string fallbackIdPath_;
};

inline std::string PrivateContextCipher::encrypt(
    const std::string& plaintext) const {
    std::string deviceId = getDeviceId(fallbackIdPath_, true);
    std::string secret = keystore::obtainSecret(store_);
    const KeyMode mode =
        secret.empty() ? KeyMode::DEVICE_ONLY : KeyMode::KEYSTORE;

    uint8_t salt[SALT_LEN];
    uint8_t iv[IV_LEN];
    if (RAND_bytes(salt, SALT_LEN) != 1 || RAND_bytes(iv, IV_LEN) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }

    uint8_t key[KEY_LEN];
    try {
        deriveKey(deviceId, secret, salt, key);
    } catch (...) {
        OPENSSL_cleanse(key, KEY_LEN);
        throw;
    }
    if (!secret.empty()) OPENSSL_cleanse(&secret[0], secret.size());

    // The tag slot is filled after encrypting.
    std::string result;
    result.reserve(HEADER_LEN + plaintext.size());
    result.append(reinterpret_cast<const char*>(MAGIC), 4);
    result.push_back(static_cast<char>(FORMAT_VERSION));
    result.push_back(static_cast<char>(mode));
    result.append(reinterpret_cast<const char*>(salt), SALT_LEN);
    result.append(reinterpret_cast<const char*>(iv), IV_LEN);
    const size_t tagOffset = result.size();
    result.append(TAG_LEN, '\0');

    uint8_t tag[TAG_LEN];
    try {
        gcmEncrypt(key, iv, plaintext, result, tag);
    } catch (...) {
        OPENSSL_cleanse(key, KEY_LEN);
        throw;
    }
    std::memcpy(&result[tagOffset], tag, TAG_LEN);
    OPENSSL_cleanse(key, KEY_LEN);
    return result;
}

inline DecryptResult PrivateContextCipher::decrypt(const std::string& blob,
                                                   std::string& out) const {
    out.clear();
    if (!isEncrypted(blob)) return DecryptResult::LEGACY_PLAINTEXT;

    if (static_cast<uint8_t>(blob[sizeof(MAGIC)]) == SUPERSEDED_VERSION)
        return DecryptResult::SUPERSEDED;
    BlobHeader header;
    if (!parseHeader(blob, header)) return DecryptResult::CORRUPTED;

    std::string secret;
    if (header.mode == KeyMode::KEYSTORE) {
        switch (keystore::fetchSecret(store_, secret)) {
            case keystore::SecretLookup::FOUND:
                break;
            case keystore::SecretLookup::MISSING:
                return DecryptResult::KEYSTORE_SECRET_LOST;
            case keystore::SecretLookup::UNAVAILABLE:
                return DecryptResult::KEYSTORE_UNAVAILABLE;
        }
    }

    std::string deviceId;
    try {
        deviceId = getDeviceId(fallbackIdPath_);
    } catch (...) {
        return DecryptResult::IO_ERROR;
    }

    uint8_t key[KEY_LEN];
    DecryptResult result = DecryptResult::OK;
    try {
        deriveKey(deviceId, secret, header.salt, key);
        if (!gcmDecrypt(key, header.iv, header.tag, header.ciphertext,
                        header.cipherlen, out)) {
            result = DecryptResult::WRONG_DEVICE;
        }
    } catch (...) {
        result = DecryptResult::IO_ERROR;
    }
    OPENSSL_cleanse(key, KEY_LEN);
    if (!secret.empty()) OPENSSL_cleanse(&secret[0], secret.size());
    if (result != DecryptResult::OK) out.clear();
    return result;
}

inline bool PrivateContextCipher::needsRewrap(const std::string& blob) const {
    if (!isEncrypted(blob)) return false;
    BlobHeader header;
    if (!parseHeader(blob, header)) return false;
    if (header.mode == KeyMode::KEYSTORE) return false;

    std::string secret = keystore::obtainSecret(store_);
    bool usable = !secret.empty();
    if (usable) OPENSSL_cleanse(&secret[0], secret.size());
    return usable;
}

/* Wrappers over the OS keystore. */
inline std::string encryptPrivateContext(const std::string& plaintext,
                                         const std::string& fallbackIdPath = "") {
    keystore::OsSecretStore store;
    return PrivateContextCipher(store, fallbackIdPath).encrypt(plaintext);
}


// The file is created 0600 by open() itself, so it is never readable by others.
inline bool writeEncryptedFile(const std::string& path, const std::string& data) {
    int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
    if (fd < 0) return false;

    ssize_t written = 0;
    size_t total = data.size();
    const char* p = data.data();
    while (written < static_cast<ssize_t>(total)) {
        ssize_t n = write(fd, p + written, total - static_cast<size_t>(written));
        if (n < 0) {
            close(fd);
            unlink(path.c_str());
            return false;
        }
        written += n;
    }

    close(fd);
    return true;
}

/* False on any failure, exceptions included, having written nothing. */
inline bool encryptToFile(const PrivateContextCipher& cipher,
                          const std::string& path,
                          const std::string& plaintext) {
    std::string encrypted;
    try {
        encrypted = cipher.encrypt(plaintext);
    } catch (...) {
        return false;
    }
    return writeEncryptedFile(path, encrypted);
}

// Empty on error.
inline std::string readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    std::stringstream buf;
    buf << f.rdbuf();
    return buf.str();
}

}  // namespace device_key
