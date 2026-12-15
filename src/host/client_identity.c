#include "client_identity.h"

#include <stdio.h>
#include <string.h>

#include "private_io.h"

void client_identity_set_paths(ClientIdentity *id, const char *data_dir,
                               const char *server_url, const char *api_key) {
    (void)snprintf(id->data_dir, sizeof(id->data_dir), "%s", data_dir);
    (void)snprintf(id->key_dir, sizeof(id->key_dir), "%s", data_dir);
    (void)snprintf(id->server_url, sizeof(id->server_url), "%s", server_url);
    (void)snprintf(id->api_key, sizeof(id->api_key), "%s", api_key);
    mkdir_private_tree(id->data_dir);
}

int client_identity_use_index(ClientIdentity *id, const char *index) {
    size_t at = strlen(id->data_dir), n = strlen(index);
    if (!n || index[0] == '.' || strchr(index, '/') || at + n + 2 > sizeof(id->data_dir)) return 0;
    (void)snprintf(id->data_dir + at, sizeof(id->data_dir) - at, "/%s", index);
    mkdir_private_tree(id->data_dir);
    id->index = index;
    return 1;
}
