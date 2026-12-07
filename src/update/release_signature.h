/*
 * The release's ML-DSA-87 signature, checked with the client's own OpenSSL:
 * openssl(1) on macOS is LibreSSL and cannot read an ML-DSA key, so the
 * updater shell script asks the installed binary instead (update_script.h).
 */
#ifndef SKYTALE_RELEASE_SIGNATURE_H
#define SKYTALE_RELEASE_SIGNATURE_H

#include <stddef.h>
#include <stdint.h>

/* ML-DSA verifies in one shot, so the whole release is held in memory while
 * it is checked; a larger file is refused rather than read. */
#define RELEASE_SIGNATURE_MAX_BYTES ((size_t)512 * 1024 * 1024)

#define RELEASE_SIGNATURE_PATH_CAP 1024

/* The suffix the release publishes the ML-DSA signature under. */
#define RELEASE_SIGNATURE_SUFFIX ".mldsa"

/* 1 when `sig` is a valid pure ML-DSA signature by `pem` over `msg`. */
int release_signature_ok(const char *pem, const uint8_t *sig, size_t sig_len,
                         const uint8_t *msg, size_t msg_len);

/* 0 when the file at `path` is signed by `pem` in `sig_path`, 1 otherwise:
 * an exit status, since a process is what the updater reads. */
int release_signature_check_files(const char *pem, const char *path, const char *sig_path);

/* `path` against the `path`.mldsa beside it, under `pem`. The release
 * publishes the signature there, so the updater passes one path. */
int release_signature_check_release_with_key(const char *pem, const char *path);

/* The updater's own question: the same, under the compiled-in key. */
int release_signature_check_release(const char *path);

#endif /* SKYTALE_RELEASE_SIGNATURE_H */
