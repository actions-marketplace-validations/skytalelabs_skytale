/* The protocol major this install last ran under. A different compiled-in
 * major means the stored secret key was made under other BFV parameters
 * and must be regenerated. */
#ifndef SKYTALE_PROTOCOL_MARKER_H
#define SKYTALE_PROTOCOL_MARKER_H

#include <stdio.h>
#include <string.h>

#include "atomic_io.h"
#include "version.h"

#define PROTOCOL_MARKER_PATH_MAX 600
#define PROTOCOL_MARKER_MAJOR_TEXT_LEN 16

static inline int read_stored_protocol(const char *data_dir, int *out_major) {
    char path[PROTOCOL_MARKER_PATH_MAX];
    snprintf(path, sizeof(path), "%s/protocol", data_dir);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int got = fscanf(f, "%d", out_major);
    fclose(f);
    return got == 1;
}

/* The protocol major this install last ran, or 0 with no marker. */
static inline int last_seen_protocol_major(const char *data_dir) {
    int stored = 0;
    return read_stored_protocol(data_dir, &stored) ? stored : 0;
}

static inline void write_stored_protocol(const char *data_dir) {
    char text[PROTOCOL_MARKER_MAJOR_TEXT_LEN];
    int n = snprintf(text, sizeof(text), "%d", SKYTALE_PROTOCOL_FMT_MAJOR);
    char path[PROTOCOL_MARKER_PATH_MAX];
    snprintf(path, sizeof(path), "%s/protocol", data_dir);
    atomic_write(path, text, (size_t)n);
}

#endif /* SKYTALE_PROTOCOL_MARKER_H */
