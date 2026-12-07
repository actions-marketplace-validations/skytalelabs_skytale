/* The client/server compat verdict, read from the /snapshot body the client
 * fetches anyway, so the handshake is one GET. compat_check.h compares; this
 * pulls release, protocol major and floor, and min_client_release from the body. */
#ifndef SKYTALE_VERSION_COMPAT_CHECK_H
#define SKYTALE_VERSION_COMPAT_CHECK_H

#include <stddef.h>

#include "compat_check.h"

/* checked is 0 when no /snapshot body was ever read; verdict.detail still
 * says why, and verdict.code is meaningless until checked is 1. */
typedef struct {
    int checked;
    CompatVerdict verdict;
} VersionCompatCheck;

/* The verdict for a /snapshot body; an omitted field stays unknown (COMPAT_UNKNOWN).
 * A refusal says to run `install_cmd`; `too_new_advice` is for a client newer than its server. */
VersionCompatCheck version_compat_check_from_body(const char *body, size_t body_len,
                                                  const char *client_release,
                                                  const char *install_cmd,
                                                  const char *too_new_advice);

/* 1 when the server would refuse this client. COMPAT_UNKNOWN is not a
 * refusal: it means one side did not publish what it speaks. */
int version_compat_check_refused(const VersionCompatCheck *c);

#endif /* SKYTALE_VERSION_COMPAT_CHECK_H */
