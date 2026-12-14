/* Per-install uuid v4, sent with the computation key upload and every /hop
 * so each request names this install's keys. Each API key has its own: minted
 * once into <data_dir>/uuid-<key tag> at mode 0600 and reused. */
#ifndef INSTALL_UUID_H
#define INSTALL_UUID_H

#include <stddef.h>
#include <stdio.h>

/* Fills `len` random bytes; returns 0 on success. */
typedef int (*InstallUuidEntropy)(unsigned char *out, size_t len);

#define INSTALL_UUID_PATH_LEN 1024

typedef struct {
    char dir[INSTALL_UUID_PATH_LEN];
    char path[INSTALL_UUID_PATH_LEN];
    InstallUuidEntropy entropy;
} InstallUuid;

/* Hex digits of sha384(api key) that name the key's uuid file. */
#define INSTALL_UUID_KEY_TAG_HEX 16

/* The uuid file of `api_key` ("" for none) under `data_dir`. */
void install_uuid_init(InstallUuid *u, const char *data_dir, const char *api_key,
                       InstallUuidEntropy entropy);

/* The shipped entropy source: /dev/urandom. */
int install_uuid_urandom(unsigned char *out, size_t len);

/* 1 when `s` is canonical 8-4-4-4-12 hex. Every uuid loaded from disk
 * passes this first. */
int install_uuid_valid(const char *s);

/* Copies the persisted uuid into `out`, minting and persisting one first
 * when the file is missing or implausible. Returns -1 when no entropy. */
int install_uuid_load_or_mint(const InstallUuid *u, char *out, size_t out_size);

/* The uuid of `api_key` ("" for none), loaded or minted. Returns 0 on
 * success, -1 after reporting to `err`. */
int install_uuid_resolve(const char *api_key, const char *data_dir,
                         InstallUuidEntropy entropy, char *out, size_t out_len,
                         FILE *err);

#endif
