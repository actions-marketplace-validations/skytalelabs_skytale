/* Atomic file write: tmp + fsync + rename, so a crash mid-write cannot
 * leave a truncated state file for the next launch to read. */
#ifndef SKYTALE_ATOMIC_IO_H
#define SKYTALE_ATOMIC_IO_H

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define ATOMIC_WRITE_TMP_CAP 640

/* Returns 0 on success, -1 otherwise with the tmp file unlinked and the
 * previous file at path (if any) untouched. The tmp name is unique, so two
 * processes writing one path cannot write into each other's tmp. */
static inline int atomic_write(const char *path, const void *data, size_t len) {
    char tmp[ATOMIC_WRITE_TMP_CAP];
    snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "wb");
    if (fwrite(data, 1, len, f) != len) { fclose(f); unlink(tmp); return -1; }
    /* A failed flush or fsync must not rename a truncated file over the good one. */
    if (fflush(f) != 0) { fclose(f); unlink(tmp); return -1; }
    if (fsync(fileno(f)) != 0) { fclose(f); unlink(tmp); return -1; }
    fclose(f);
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

#endif /* SKYTALE_ATOMIC_IO_H */
