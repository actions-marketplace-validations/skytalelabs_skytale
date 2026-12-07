#include "server_error.h"

#include <stdio.h>
#include <string.h>

/* Copies the first `<key>: "..."` value into out (truncated); 0 when absent.
 * The required colon keeps {"status":"error"} from matching "error". */
static int quoted_field(const uint8_t *body, size_t len, const char *key, char *out, size_t out_len) {
    const char *text = (const char *)body;
    const char *end = text + len;
    size_t klen = strlen(key);
    const char *p = NULL;
    for (size_t i = 0; i + klen <= len; i++)
        if (memcmp(text + i, key, klen) == 0) { p = text + i; break; }
    if (!p) return 0;
    p = memchr(p + klen, ':', (size_t)(end - (p + klen)));
    if (!p) return 0;
    p++;
    while (p < end && *p == ' ') p++;
    if (p >= end || *p != '"') return 0;
    p++;
    const char *q = memchr(p, '"', (size_t)(end - p));
    if (!q) return 0;
    size_t n = (size_t)(q - p);
    if (n >= out_len) n = out_len - 1;
    memcpy(out, p, n);
    out[n] = '\0';
    return 1;
}

void server_error_message(const uint8_t *body, size_t len, long http_code,
                          const char *fallback, ClientProduct product,
                          ErrorSink sink) {
    char *out = sink.buf;
    size_t out_len = sink.cap;
    out[0] = '\0';
    /* "message" first: when a body has both, "message" is the sentence. */
    if (body && len > 0
        && (quoted_field(body, len, "\"message\"", out, out_len)
            || quoted_field(body, len, "\"error\"", out, out_len)))
        return;
    if (http_code == 401) {
        snprintf(out, out_len, "Invalid API key: the server rejected these credentials. "
                 "Check api_key in %s.", client_config_path(product));
        return;
    }
    if (http_code == 429) {
        snprintf(out, out_len, "Rate limit reached. Try again later or upgrade at skytalelabs.com");
        return;
    }
    if (http_code == 503 || http_code == 504) {
        snprintf(out, out_len, "Server temporarily unavailable. Try again in a few seconds.");
        return;
    }
    if (http_code == 426) {
        snprintf(out, out_len, "Client update required by the server. Update: %s",
                 client_install_command(product));
        return;
    }
    if (http_code > 0) {
        snprintf(out, out_len, "%s (HTTP %ld)", fallback, http_code);
        return;
    }
    snprintf(out, out_len, "Could not reach server. Check your internet connection.");
}
