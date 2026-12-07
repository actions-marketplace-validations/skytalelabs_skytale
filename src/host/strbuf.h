/* The growable byte buffer responses are assembled in. Allocation failure
 * aborts inside xalloc, so no function reports one. */
#ifndef SKYTALE_STRBUF_H
#define SKYTALE_STRBUF_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} Strbuf;

/* An empty buffer owning nothing; sb_free returns it to this state. */
void sb_init(Strbuf *sb);

/* Room for `extra` more bytes beyond len, doubling from 256. */
void sb_ensure(Strbuf *sb, size_t extra);

void sb_add(Strbuf *sb, const char *s, size_t n);
void sb_adds(Strbuf *sb, const char *s);
void sb_addc(Strbuf *sb, char c);
void sb_free(Strbuf *sb);

/* NUL-terminate without counting it in len; valid until the next add. */
char *sb_cstr(Strbuf *sb);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_STRBUF_H */
