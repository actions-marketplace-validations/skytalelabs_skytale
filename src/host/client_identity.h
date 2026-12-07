/* The client's identity and credentials: API key, server url, data dir,
 * per-install uuid, the X-Keys-Hash each /hop carries, and when the run may
 * upload computation keys again. */
#ifndef CLIENT_IDENTITY_H
#define CLIENT_IDENTITY_H

#include "keys_hash_cache.h"
#include "keys_upload_state.h"

typedef struct {
    char api_key[512];
    char server_url[512];
    char data_dir[512];
    char uuid[128];
    char keys_hash[KEYS_HASH_HEX_LEN + 1];
    /* When this process may upload computation keys again. */
    KeysUpload key_upload;
} ClientIdentity;

/* Copies data_dir, server_url and api_key (truncating) and creates the
 * data dir owner-only. Mints no uuid. */
void client_identity_set_paths(ClientIdentity *id, const char *data_dir,
                               const char *server_url, const char *api_key);

#endif
