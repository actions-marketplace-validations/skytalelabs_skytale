#include "release_signature.h"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>

#include "release_mldsa_pubkey.h"

/* The file's bytes, or NULL when it cannot be read, is empty or is past the
 * cap. A short read is a different message: the signature will not verify. */
static uint8_t *slurp(const char *path, size_t *len) {
    *len = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    /* An unseekable stream reports -1 here, which the size test refuses. */
    (void)fseek(f, 0, SEEK_END);
    long size = ftell(f);
    rewind(f);
    uint8_t *buf = size > 0 && (size_t)size <= RELEASE_SIGNATURE_MAX_BYTES
                       ? malloc((size_t)size)
                       : NULL;
    size_t got = buf ? fread(buf, 1, (size_t)size, f) : 0;
    (void)fclose(f);
    *len = got;
    if (got) return buf;
    free(buf);
    return NULL;
}

int release_signature_ok(const char *pem, const uint8_t *sig, size_t sig_len,
                         const uint8_t *msg, size_t msg_len) {
    if (!sig_len || !msg_len) return 0;
    /* A failed allocation (OOM only) reads back as a key that does not parse. */
    BIO *bio = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) return 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    /* A NULL digest name is pure ML-DSA: FIPS 204 hashes the message itself,
     * and OpenSSL refuses a digest for this key type. */
    int ok = EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1 &&
             EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    return ok;
}

int release_signature_check_files(const char *pem, const char *path, const char *sig_path) {
    size_t msg_len = 0, sig_len = 0;
    uint8_t *msg = slurp(path, &msg_len);
    uint8_t *sig = slurp(sig_path, &sig_len);
    int ok = msg && sig && release_signature_ok(pem, sig, sig_len, msg, msg_len);
    free(msg);
    free(sig);
    return ok ? 0 : 1;
}

int release_signature_check_release_with_key(const char *pem, const char *path) {
    char sig_path[RELEASE_SIGNATURE_PATH_CAP];
    size_t n = (size_t)snprintf(sig_path, sizeof(sig_path), "%s%s", path,
                                RELEASE_SIGNATURE_SUFFIX);
    if (n >= sizeof(sig_path)) return 1;
    return release_signature_check_files(pem, path, sig_path);
}

int release_signature_check_release(const char *path) {
    return release_signature_check_release_with_key(SKYTALE_RELEASE_MLDSA_PUBKEY_PEM, path);
}
