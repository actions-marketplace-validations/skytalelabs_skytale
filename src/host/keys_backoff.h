/* The stored key-upload state (keys_upload_state.h), kept in the data dir
 * so a new process honours an earlier one's cooldown. */
#ifndef KEYS_BACKOFF_H
#define KEYS_BACKOFF_H

#include "keys_upload_state.h"

typedef struct {
    char marker_path[600];
} KeysBackoff;

void keys_backoff_init(KeysBackoff *b, const char *data_dir);

/* The stored state. No marker, or one the codec refuses, is an open gate. */
KeysUpload keys_backoff_load(const KeysBackoff *b);

/* Store `s`, removing the marker for a state that leaves none. */
void keys_backoff_save(const KeysBackoff *b, const KeysUpload *s);

#endif
