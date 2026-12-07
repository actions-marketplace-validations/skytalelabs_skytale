/* The user-facing line for a failed server response: the body's "message",
 * else its "error", else a message keyed by the HTTP status (a 401 names
 * the config file, a 426 the install command). */
#ifndef SERVER_ERROR_H
#define SERVER_ERROR_H

#include <stddef.h>
#include <stdint.h>

#include "client_product.h"

/* The caller-owned buffer a message is written into. */
typedef struct {
    char *buf;
    size_t cap;
} ErrorSink;

/* Writes the message for `body` and `http_code` (0: no response) into `sink`.
 * `fallback` names the operation for statuses without a fixed message. */
void server_error_message(const uint8_t *body, size_t len, long http_code,
                          const char *fallback, ClientProduct product,
                          ErrorSink sink);

#endif
