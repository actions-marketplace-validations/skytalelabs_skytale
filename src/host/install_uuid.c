#include "install_uuid.h"

#include "home_lock.h"

#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#define NIBBLE_BITS 4
#define NIBBLE_MASK 0xf

/* The key's sha256, cut to the tag: the file name never spells the key. */
static void key_tag(const char *api_key, char out[INSTALL_UUID_KEY_TAG_HEX + 1]) {
    static const char hex[] = "0123456789abcdef";
    unsigned char digest[SHA256_DIGEST_LENGTH];
    unsigned int digest_len = 0;
    EVP_Digest(api_key, strlen(api_key), digest, &digest_len, EVP_sha256(), NULL);
    for (size_t i = 0; i < INSTALL_UUID_KEY_TAG_HEX / 2; i++) {
        out[2 * i] = hex[digest[i] >> NIBBLE_BITS];
        out[(2 * i) + 1] = hex[digest[i] & NIBBLE_MASK];
    }
    out[INSTALL_UUID_KEY_TAG_HEX] = '\0';
}

void install_uuid_init(InstallUuid *u, const char *data_dir, const char *api_key,
                       InstallUuidEntropy entropy) {
    char tag[INSTALL_UUID_KEY_TAG_HEX + 1];
    key_tag(api_key, tag);
    (void)snprintf(u->dir, sizeof(u->dir), "%s", data_dir);
    (void)snprintf(u->path, sizeof(u->path), "%s/uuid-%s", data_dir, tag);
    u->entropy = entropy;
}

/* The kernel CSPRNG straight from the syscall: same source as /dev/urandom
 * with no device path to open, no fd to exhaust. */
int install_uuid_urandom(unsigned char *out, size_t len) {
#if defined(__APPLE__)
    return getentropy(out, len) == 0 ? 0 : -1;
#else
    ssize_t got = getrandom(out, len, 0);
    return (got >= 0 && (size_t)got == len) ? 0 : -1;
#endif
}

int install_uuid_valid(const char *s) {
    if (!s || strlen(s) != 36) return 0;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return 0;
        } else if (!strchr("0123456789abcdefABCDEF", s[i])) {
            return 0;
        }
    }
    return 1;
}

/* The value goes into request URLs, so only the canonical 8-4-4-4-12 shape
 * is loaded; anything else is replaced by a fresh mint. */
static int load_existing(const InstallUuid *u, char *out, size_t out_size) {
    FILE *f = fopen(u->path, "r");
    if (!f) return 0;
    char buf[64];
    int ok = fgets(buf, sizeof(buf), f) != NULL;
    fclose(f);
    if (!ok) return 0;
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    if (!install_uuid_valid(buf) || strlen(buf) >= out_size) return 0;
    snprintf(out, out_size, "%s", buf);
    return 1;
}

static void format_v4(const unsigned char rnd[16], char hex[40]) {
    unsigned char b[16];
    memcpy(b, rnd, 16);
    /* RFC 4122 v4: top nibble of byte 6 is 4; top two bits of byte 8 are 10. */
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    snprintf(hex, 40,
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* tmp + chmod + rename: the uuid is never readable by other users. */
static void persist(const InstallUuid *u, const char *hex) {
    char tmp[1100];
    snprintf(tmp, sizeof(tmp), "%s.tmp", u->path);
    FILE *f = fopen(tmp, "w");
    if (!f) return;
    fputs(hex, f);
    fclose(f);
    chmod(tmp, 0600);
    rename(tmp, u->path);
}

/* Delete the unkeyed uuid file: nothing reads it. */
static void retire_shared(const InstallUuid *u) {
    char old[sizeof(u->path)];
    (void)snprintf(old, sizeof(old), "%s/uuid", u->dir);
    (void)unlink(old);
}

static int load_or_mint(const InstallUuid *u, char *out, size_t out_size) {
    retire_shared(u);
    if (load_existing(u, out, out_size)) return 0;
    unsigned char rnd[16];
    if (u->entropy(rnd, sizeof(rnd)) != 0) return -1;
    char hex[40];
    format_v4(rnd, hex);
    persist(u, hex);
    snprintf(out, out_size, "%s", hex);
    return 0;
}

/* Under the home lock, so concurrent processes agree on one uuid. */
int install_uuid_load_or_mint(const InstallUuid *u, char *out, size_t out_size) {
    int lock = home_lock_acquire(u->dir);
    int rc = load_or_mint(u, out, out_size);
    home_lock_release(lock);
    return rc;
}

int install_uuid_resolve(const char *api_key, const char *data_dir,
                         InstallUuidEntropy entropy, char *out, size_t out_len,
                         FILE *err) {
    InstallUuid install_uuid;
    install_uuid_init(&install_uuid, data_dir, api_key, entropy);
    if (install_uuid_load_or_mint(&install_uuid, out, out_len) == 0) return 0;
    (void)fprintf(err, "skytale: failed to load/mint client uuid in %s\n", data_dir);
    return -1;
}
