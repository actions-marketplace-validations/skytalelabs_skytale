/*
 * Allocation helpers that exit with a message on OOM. They do not bound a
 * size: cap any length read off the wire first. libcurl write callbacks
 * must not use them, since those return a short write instead.
 */
#ifndef SKYTALE_XALLOC_H
#define SKYTALE_XALLOC_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static inline void xalloc_die(void) {
    fputs("skytale: out of memory\n", stderr);
    fflush(stderr);
    _exit(1);
}

static inline void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) xalloc_die();
    return p;
}

static inline void *xcalloc(size_t n, size_t s) {
    void *p = calloc(n, s);
    if (!p) xalloc_die();
    return p;
}

static inline void *xrealloc(void *p, size_t n) {
    void *r = realloc(p, n);
    if (!r) xalloc_die();
    return r;
}


static inline char *xstrdup(const char *s) {
    char *r = strdup(s);
    if (!r) xalloc_die();
    return r;
}

#endif /* SKYTALE_XALLOC_H */
