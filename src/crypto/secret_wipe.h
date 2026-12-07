/*
 * Wipes secret keys before their memory is released, since freed bytes stay
 * readable in core dumps and swap. OPENSSL_cleanse is used because the
 * optimiser may delete a plain memset as a dead store.
 */
#ifndef SKYTALE_SECRET_WIPE_H
#define SKYTALE_SECRET_WIPE_H

#include <stddef.h>
#include <openssl/crypto.h>

static inline void secret_wipe(void *buf, size_t len) {
    OPENSSL_cleanse(buf, len);
}

#ifdef __cplusplus
#include <string>

inline void secret_wipe_string(std::string &s) {
    secret_wipe(&s[0], s.size());
}

/* Wipes the held string at scope exit, on early return or exception. */
class WipedString {
public:
    explicit WipedString(std::string &s) : s_(s) {}
    ~WipedString() { secret_wipe_string(s_); }
    WipedString(const WipedString &) = delete;
    WipedString &operator=(const WipedString &) = delete;

private:
    std::string &s_;
};
#endif

#endif /* SKYTALE_SECRET_WIPE_H */
