/* Cache-file hygiene for the data directory: one warmup file per snapshot, plus
 * a ".part" file for a download in progress. A partial belongs to the snapshot
 * in its name, so the current snapshot's partial survives a relaunch and resumes.
 * Header-only (libc); the directory and current snapshot are passed in. */
#ifndef WARMUP_CACHE_H
#define WARMUP_CACHE_H

#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define WARMUP_CACHE_PREFIX "warmup_"

/* Snapshot suffixes this client writes are 16 hex characters. */
#define WARMUP_CACHE_SUFFIX_LEN 16

typedef enum {
    WARMUP_CACHE_KEEP = 0,
    WARMUP_CACHE_DELETE = 1,
} WarmupCacheVerdict;

/* Length of the snapshot suffix between prefix and extension, after stripping a
 * ".part" tail. Returns 0 if the name carries no extension. */
static inline int warmup_cache_suffix_len(const char *name, size_t prefix_len,
                                          size_t *out_len) {
    const char *suffix = name + prefix_len;
    const char *end = name + strlen(name);
    if ((size_t)(end - name) > 5 && strcmp(end - 5, ".part") == 0) end -= 5;
    const char *dot = NULL;
    for (const char *p = suffix; p < end; p++)
        if (*p == '.') dot = p;
    if (!dot) return 0;
    *out_len = (size_t)(dot - suffix);
    return 1;
}

static inline int warmup_cache_is_hex(const char *s, size_t len) {
    if (len == 0) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return 0;
    }
    return 1;
}

/* What to do with one filename in the data directory. warmup_<x> with a non-hex
 * <x>, or with a snapshot other than `current`, is deleted. With `current` NULL or
 * empty, hex-suffixed files are kept, so a network blip forces no re-download. */
static inline WarmupCacheVerdict warmup_cache_verdict(const char *name,
                                                      const char *current) {
    size_t prefix_len = strlen(WARMUP_CACHE_PREFIX);
    if (strncmp(name, WARMUP_CACHE_PREFIX, prefix_len) != 0) return WARMUP_CACHE_KEEP;
    size_t suffix_len = 0;
    if (!warmup_cache_suffix_len(name, prefix_len, &suffix_len))
        return WARMUP_CACHE_KEEP;
    const char *suffix = name + prefix_len;
    if (!warmup_cache_is_hex(suffix, suffix_len)) return WARMUP_CACHE_DELETE;
    if (!current || !current[0]) return WARMUP_CACHE_KEEP;
    int is_current = (suffix_len == WARMUP_CACHE_SUFFIX_LEN &&
                      memcmp(suffix, current, WARMUP_CACHE_SUFFIX_LEN) == 0);
    return is_current ? WARMUP_CACHE_KEEP : WARMUP_CACHE_DELETE;
}

/* --repair: delete everything the next run can re-fetch, current snapshot included. */
static inline WarmupCacheVerdict warmup_cache_repair_verdict(const char *name,
                                                             const char *current) {
    (void)current;
    if (strncmp(name, WARMUP_CACHE_PREFIX, strlen(WARMUP_CACHE_PREFIX)) == 0)
        return WARMUP_CACHE_DELETE;
    return WARMUP_CACHE_KEEP;
}

typedef WarmupCacheVerdict (*WarmupCacheJudge)(const char *name,
                                               const char *current);

/* Apply a verdict function to every entry in dir. Returns the number
 * deleted. */
static inline int warmup_cache_sweep_dir(const char *dir, const char *current,
                                         WarmupCacheJudge judge) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    int deleted = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (judge(de->d_name, current) != WARMUP_CACHE_DELETE) continue;
        char path[1100];
        snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
        if (unlink(path) == 0) deleted++;
    }
    closedir(d);
    return deleted;
}

/* The per-launch sweep: stale-only, keyed by the current snapshot. */
static inline int warmup_cache_cleanup_dir(const char *dir, const char *current) {
    return warmup_cache_sweep_dir(dir, current, warmup_cache_verdict);
}

/* The --repair sweep: every re-fetchable file, current or not. */
static inline int warmup_cache_repair_dir(const char *dir) {
    return warmup_cache_sweep_dir(dir, NULL, warmup_cache_repair_verdict);
}

#endif /* WARMUP_CACHE_H */
