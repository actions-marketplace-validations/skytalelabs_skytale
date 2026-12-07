#include "keys_backoff.h"
#include "atomic_io.h"

#include <stdio.h>
#include <unistd.h>

static const char MARKER_NAME[] = "keys_failed_at";

void keys_backoff_init(KeysBackoff *b, const char *data_dir) {
    snprintf(b->marker_path, sizeof(b->marker_path), "%s/%s", data_dir, MARKER_NAME);
}

KeysUpload keys_backoff_load(const KeysBackoff *b) {
    KeysUpload s = KEYS_UPLOAD_INIT;
    char text[KEYS_UPLOAD_MARKER_CAP] = "";
    FILE *f = fopen(b->marker_path, "r");
    if (!f) return s;
    text[fread(text, 1, sizeof(text) - 1, f)] = '\0';
    fclose(f);
    (void)keys_upload_decode(text, &s);
    return s;
}

void keys_backoff_save(const KeysBackoff *b, const KeysUpload *s) {
    char text[KEYS_UPLOAD_MARKER_CAP];
    const int n = keys_upload_encode(s, text);
    if (n > 0) atomic_write(b->marker_path, text, (size_t)n);
    else unlink(b->marker_path);
}
