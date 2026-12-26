/* The client's identity and credentials: API key, server url, data dir,
 * per-install uuid, the X-Keys-Hash each /hop carries, and when the run may
 * upload computation keys again. */
#ifndef CLIENT_IDENTITY_H
#define CLIENT_IDENTITY_H

#include "keys_hash_cache.h"
#include "keys_upload_state.h"

/* Room for a directory path. */
#define CLIENT_DIR_CAP 512
#define CLIENT_API_KEY_CAP 512
#define CLIENT_SERVER_URL_CAP 512
#define CLIENT_UUID_CAP 128

typedef struct {
    char api_key[CLIENT_API_KEY_CAP];
    char server_url[CLIENT_SERVER_URL_CAP];
    char data_dir[CLIENT_DIR_CAP];
    /* Where the secret key and the install id live: data_dir, until an index moves that. */
    char key_dir[CLIENT_DIR_CAP];
    /* The index this identity's requests name; NULL names the egress policy's pinned one. */
    const char *index;
    char uuid[CLIENT_UUID_CAP];
    char keys_hash[KEYS_HASH_HEX_LEN + 1];
    /* When this process may upload computation keys again. */
    KeysUpload key_upload;
} ClientIdentity;

/* Copies data_dir, server_url and api_key (truncating) and creates the
 * data dir owner-only. Mints no uuid. */
void client_identity_set_paths(ClientIdentity *id, const char *data_dir,
                               const char *server_url, const char *api_key);

/* Names `index` on this identity's requests and moves the data dir to its
 * `index` subdirectory, created owner-only: the warmup and the record of the
 * key upload are one index's. The secret key and install id stay in key_dir.
 * `index` is borrowed. 0, nothing changed, for a name that is no single path
 * component. */
int client_identity_use_index(ClientIdentity *id, const char *index);

#endif
