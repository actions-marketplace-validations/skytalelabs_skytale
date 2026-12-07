/*
 * The OS-keystore secret mixed into the private-context file key (device_key.h):
 * lowercase hex of 32 random bytes, used verbatim as the HMAC key.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include <openssl/crypto.h>
#include <openssl/rand.h>

#if defined(__APPLE__)
// A non-synchronizable Keychain item: off iCloud, so the device binding holds.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#else
// The Secret Service via libsecret, loaded with dlopen.
#include <dlfcn.h>
#endif

namespace keystore {

static constexpr size_t SECRET_LEN = 32;
static constexpr size_t SECRET_HEX_LEN = SECRET_LEN * 2;

static constexpr const char* SERVICE = "skytale";
static constexpr const char* ACCOUNT = "private-context-key";

// MISSING is permanent; UNAVAILABLE is retryable and must not delete the key file.
enum class SecretLookup {
    FOUND,
    MISSING,      // a keystore answered and holds no item for us
    UNAVAILABLE,  // no keystore answered at all
};

class SecretStore {
public:
    virtual ~SecretStore() = default;
    // On FOUND, `out` holds the stored secret hex.
    virtual SecretLookup fetch(std::string& out) const = 0;
    virtual bool store(const std::string& secretHex) const = 0;
};

#if defined(__APPLE__)

namespace detail {

class CfRef {
public:
    explicit CfRef(CFTypeRef ref) : ref_(ref) {}
    ~CfRef() {
        if (ref_) CFRelease(ref_);
    }
    CfRef(const CfRef&) = delete;
    CfRef& operator=(const CfRef&) = delete;
    CFTypeRef get() const { return ref_; }

private:
    CFTypeRef ref_;
};

inline CFStringRef cfString(const char* s) {
    return CFStringCreateWithCString(kCFAllocatorDefault, s,
                                     kCFStringEncodingUTF8);
}

/* The query naming our one Keychain item; fetch and store both start here. */
class ItemQuery {
public:
    ItemQuery()
        : dict_(CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                                          &kCFTypeDictionaryKeyCallBacks,
                                          &kCFTypeDictionaryValueCallBacks)) {
        CfRef service(cfString(SERVICE));
        CfRef account(cfString(ACCOUNT));
        set(kSecClass, kSecClassGenericPassword);
        set(kSecAttrService, service.get());
        set(kSecAttrAccount, account.get());
    }
    ~ItemQuery() {
        if (dict_) CFRelease(dict_);
    }
    ItemQuery(const ItemQuery&) = delete;
    ItemQuery& operator=(const ItemQuery&) = delete;

    void set(CFTypeRef key, CFTypeRef value) {
        CFDictionarySetValue(dict_, key, value);
    }
    CFDictionaryRef get() const { return dict_; }

private:
    CFMutableDictionaryRef dict_;
};

/* UI off for one call: with no reachable default keychain, SecItemAdd raises
 * a "keychain cannot be found" dialog. The deprecated switch is the only off. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
class NoKeychainUi {
public:
    NoKeychainUi() {
        SecKeychainGetUserInteractionAllowed(&prev_);
        SecKeychainSetUserInteractionAllowed(false);
    }
    ~NoKeychainUi() { SecKeychainSetUserInteractionAllowed(prev_); }
    NoKeychainUi(const NoKeychainUi&) = delete;
    NoKeychainUi& operator=(const NoKeychainUi&) = delete;

private:
    Boolean prev_ = true;
};
#pragma clang diagnostic pop

}  // namespace detail

class OsSecretStore final : public SecretStore {
public:
    SecretLookup fetch(std::string& out) const override {
        detail::NoKeychainUi noUi;
        detail::ItemQuery query;
        query.set(kSecReturnData, kCFBooleanTrue);
        query.set(kSecMatchLimit, kSecMatchLimitOne);

        CFTypeRef found = nullptr;
        OSStatus st = SecItemCopyMatching(query.get(), &found);
        if (st == errSecItemNotFound) return SecretLookup::MISSING;
        if (st != errSecSuccess || !found) return SecretLookup::UNAVAILABLE;

        detail::CfRef owned(found);
        CFDataRef bytes = reinterpret_cast<CFDataRef>(found);
        out.assign(reinterpret_cast<const char*>(CFDataGetBytePtr(bytes)),
                   static_cast<size_t>(CFDataGetLength(bytes)));
        return SecretLookup::FOUND;
    }

    bool store(const std::string& secretHex) const override {
        detail::NoKeychainUi noUi;
        detail::ItemQuery query;
        // Off iCloud Keychain, so the file cannot decrypt on a second machine.
        query.set(kSecAttrSynchronizable, kCFBooleanFalse);
        detail::CfRef value(CFDataCreate(
            kCFAllocatorDefault,
            reinterpret_cast<const UInt8*>(secretHex.data()),
            static_cast<CFIndex>(secretHex.size())));
        query.set(kSecValueData, value.get());
        return SecItemAdd(query.get(), nullptr) == errSecSuccess;
    }
};

#else

namespace detail {

/* libsecret's schema layout from secret-schema.h, declared here because the
 * library is loaded at runtime. SECRET_SCHEMA_ATTRIBUTE_STRING is 0. */
struct SecretSchemaAttribute {
    const char* name;
    int type;
};

struct SecretSchema {
    const char* name;
    int flags;
    SecretSchemaAttribute attributes[32];
    int reserved;
    void* reserved1;
    void* reserved2;
    void* reserved3;
    void* reserved4;
    void* reserved5;
    void* reserved6;
    void* reserved7;
};

inline const SecretSchema& schema() {
    static const SecretSchema s = {
        "xyz.skytalelabs.PrivateContextKey",
        0,
        {{"service", 0}, {"account", 0}},
        0,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    return s;
}

class SecretServiceLib {
public:
    using LookupFn = char* (*)(const SecretSchema*, void*, void**, ...);
    using StoreFn = int (*)(const SecretSchema*, const char*, const char*,
                            const char*, void*, void**, ...);
    using FreeFn = void (*)(char*);
    using ErrorFreeFn = void (*)(void*);

    SecretServiceLib() {
        // RTLD_GLOBAL so g_error_free resolves via RTLD_DEFAULT. Never
        // dlclosed: libsecret's GObject types cannot be unregistered.
        void* h = dlopen("libsecret-1.so.0", RTLD_LAZY | RTLD_GLOBAL);
        if (!h) return;
        // Through void** to avoid the -pedantic object-to-function cast warning.
        *reinterpret_cast<void**>(&lookup) =
            dlsym(h, "secret_password_lookup_sync");
        *reinterpret_cast<void**>(&put) =
            dlsym(h, "secret_password_store_sync");
        *reinterpret_cast<void**>(&release) =
            dlsym(h, "secret_password_free");
        *reinterpret_cast<void**>(&errorFree) =
            dlsym(RTLD_DEFAULT, "g_error_free");
    }

    bool ready() const { return lookup && put && release && errorFree; }

    LookupFn lookup = nullptr;
    StoreFn put = nullptr;
    FreeFn release = nullptr;
    ErrorFreeFn errorFree = nullptr;
};

}  // namespace detail

class OsSecretStore final : public SecretStore {
public:
    SecretLookup fetch(std::string& out) const override {
        if (!lib_.ready()) return SecretLookup::UNAVAILABLE;
        void* err = nullptr;
        char* pw = lib_.lookup(&detail::schema(), nullptr, &err, "service",
                               SERVICE, "account", ACCOUNT, nullptr);
        if (err) {
            // A GError means the service did not answer: retryable.
            lib_.errorFree(err);
            if (pw) lib_.release(pw);
            return SecretLookup::UNAVAILABLE;
        }
        if (!pw) return SecretLookup::MISSING;
        out.assign(pw);
        lib_.release(pw);
        return SecretLookup::FOUND;
    }

    bool store(const std::string& secretHex) const override {
        if (!lib_.ready()) return false;
        void* err = nullptr;
        int ok = lib_.put(&detail::schema(), nullptr,
                          "Skytale private context key", secretHex.c_str(),
                          nullptr, &err, "service", SERVICE, "account",
                          ACCOUNT, nullptr);
        if (err) {
            lib_.errorFree(err);
            return false;
        }
        return ok != 0;
    }

private:
    detail::SecretServiceLib lib_;
};

#endif

inline std::string toHex(const uint8_t* p, size_t n) {
    static const char DIGITS[] = "0123456789abcdef";
    std::string hex;
    hex.reserve(n * 2);
    for (size_t i = 0; i < n; i++) {
        hex.push_back(DIGITS[p[i] >> 4]);
        hex.push_back(DIGITS[p[i] & 0x0f]);
    }
    return hex;
}

/* A stored value of the wrong length was not written by us: MISSING. */
inline SecretLookup fetchSecret(const SecretStore& store, std::string& out) {
    SecretLookup found = store.fetch(out);
    if (found == SecretLookup::FOUND && out.size() != SECRET_HEX_LEN) {
        OPENSSL_cleanse(&out[0], out.size());
        out.clear();
        return SecretLookup::MISSING;
    }
    return found;
}

/* Both values are the process's own, so a plain compare is enough. */
inline bool storedSecretReadsBack(const SecretStore& store,
                                  const std::string& expected) {
    std::string readBack;
    bool same = fetchSecret(store, readBack) == SecretLookup::FOUND &&
                readBack == expected;
    if (!readBack.empty()) OPENSSL_cleanse(&readBack[0], readBack.size());
    return same;
}

/* Empty on any failure, including a stored secret that does not read back,
 * since wrapping under it would make the key file unreadable. */
inline std::string mintSecret(const SecretStore& store) {
    uint8_t raw[SECRET_LEN];
    if (RAND_bytes(raw, static_cast<int>(SECRET_LEN)) != 1) return {};
    std::string hex = toHex(raw, SECRET_LEN);
    OPENSSL_cleanse(raw, SECRET_LEN);
    if (store.store(hex) && storedSecretReadsBack(store, hex)) return hex;
    OPENSSL_cleanse(&hex[0], hex.size());
    return {};
}

/* The stored secret, or a newly minted one. Empty when no keystore answered. */
inline std::string obtainSecret(const SecretStore& store) {
    std::string secret;
    switch (fetchSecret(store, secret)) {
        case SecretLookup::FOUND:
            return secret;
        case SecretLookup::UNAVAILABLE:
            return {};
        case SecretLookup::MISSING:
            break;
    }
    return mintSecret(store);
}

}  // namespace keystore
