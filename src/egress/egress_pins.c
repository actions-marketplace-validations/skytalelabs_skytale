/* Fills an EgressPolicy from its spec and an EgressCapture from what egress
 * read or sent. */
#include "egress_pins.h"
#include "egress_url_policy.h"
#include "snapshot_body.h"

#include <openssl/sha.h>
#include <fcntl.h>
#include <unistd.h>

#include <stdio.h>
#include <string.h>

void egress_policy_init(EgressPolicy *p, const EgressPolicySpec *spec) {
    if (p->pinned) return;             /* first caller wins */
    p->pinned = 1;
    if (egress_base_shape_ok(spec->server))
        (void)snprintf(p->server, sizeof(p->server), "%s", spec->server);
    (void)snprintf(p->uuid, sizeof(p->uuid), "%s", spec->uuid ? spec->uuid : "");
    (void)snprintf(p->version, sizeof(p->version), "%s",
             spec->version ? spec->version : "");
    if (spec->api_key && spec->api_key[0])
        (void)snprintf(p->bearer, sizeof(p->bearer), "Bearer %s", spec->api_key);
    else
        p->bearer[0] = '\0';
}

void egress_policy_pin_index(EgressPolicy *p, const char *index) {
    if (p->index_pinned) return;       /* first caller wins */
    p->index_pinned = 1;
    (void)snprintf(p->index, sizeof(p->index), "%s", index);
}

void egress_policy_pin_second_index(EgressPolicy *p, const char *index) {
    if (p->second_pinned) return;      /* first caller wins */
    p->second_pinned = 1;
    if (strcmp(index, p->index) != 0)
        (void)snprintf(p->second_index, sizeof(p->second_index), "%s", index);
}

/* The header that names a request's index, with the space egress admits after it. */
#define INDEX_HEADER "X-Skytale-Index:"

int egress_names_second_index(const EgressPolicy *p, const EgressRequest *req) {
    for (int i = 0; p->second_index[0] && req->headers && req->headers[i]; i++) {
        const char *v = req->headers[i];
        if (strncmp(v, INDEX_HEADER, sizeof(INDEX_HEADER) - 1) != 0) continue;
        v += sizeof(INDEX_HEADER) - 1;
        while (*v == ' ') v++;
        if (strcmp(v, p->second_index) == 0) return 1;
    }
    return 0;
}

void egress_policy_pin_routes(EgressPolicy *p, unsigned routes) {
    if (p->routes_pinned) return;      /* first caller wins */
    p->routes_pinned = 1;
    p->routes = routes;
}

int egress_capture_has_keys_hash(const EgressCapture *c) {
    return c->keys_hash[0] != '\0';
}

int egress_capture_pins_keys_hash(const EgressCapture *c, const char *hex) {
    return egress_capture_has_keys_hash(c) && strcmp(c->keys_hash, hex) == 0;
}

/* Admits only a 32-hex line. 0 leaves `out` untouched. */
static int read_keys_hash_store(const char *path, char out[33]) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[64] = {0};
    int ok = 0;
    if (fgets(buf, sizeof(buf), f)) {
        buf[strcspn(buf, "\r\n")] = '\0';
        ok = strlen(buf) == 32 &&
             strspn(buf, "0123456789abcdefABCDEF") == 32;
    }
    (void)fclose(f);
    if (ok) memcpy(out, buf, 33);
    return ok;
}

/* Only egress_capture_keys_hash writes the store, so no caller can seed a hash. */
void egress_capture_open_keys_hash(EgressCapture *c, const char *path) {
    (void)snprintf(c->keys_hash_path, sizeof(c->keys_hash_path), "%s", path ? path : "");
    c->keys_hash[0] = '\0';
    if (!c->keys_hash_path[0]) return;
    (void)read_keys_hash_store(c->keys_hash_path, c->keys_hash);
}

/* Adopt a hash another local process uploaded, only if the store holds it. */
int egress_capture_adopt_keys_hash(EgressCapture *c, const char *hex) {
    char stored[33];
    if (!c->keys_hash_path[0] || !read_keys_hash_store(c->keys_hash_path, stored))
        return 0;
    if (strcmp(stored, hex) != 0) return 0;
    (void)snprintf(c->keys_hash, sizeof(c->keys_hash), "%s", stored);
    return 1;
}

/* The first 16 bytes of SHA-384 of the key upload, as hex. */
void egress_capture_keys_hash(EgressCapture *c, const uint8_t *body, size_t len) {
    unsigned char d[SHA384_DIGEST_LENGTH];
    SHA384(body, len, d);
    for (size_t i = 0; i < 16; i++)
        (void)snprintf(c->keys_hash + i * 2, 3, "%02x", d[i]);
    if (!c->keys_hash_path[0]) return;
    int fd = open(c->keys_hash_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    dprintf(fd, "%s\n", c->keys_hash);
    close(fd);
}

/* Only a reply snapshot_body.h accepts moves the pin. */
void egress_capture_snapshot(EgressCapture *c, const char *body, size_t len) {
    SnapshotBody parsed;
    if (snapshot_body_parse(body, len, &parsed) != 0) return;
    (void)snprintf(c->snap_id, sizeof(c->snap_id), "%s", parsed.id);
    c->warmup_size = parsed.warmup_size;
}

static int url_path_ends_with(const char *url, const char *tail) {
    const char *q = strchr(url, '?');
    size_t plen = q ? (size_t)(q - url) : strlen(url);
    size_t tlen = strlen(tail);
    return plen >= tlen && memcmp(url + plen - tlen, tail, tlen) == 0;
}

/* Only an upload the server accepted (2xx) moves the pin. */
void egress_capture_from_upload(EgressCapture *c, const char *url,
                                const EgressRequest *req, const CurlBuf *resp) {
    if (resp->http_code < 200 || resp->http_code >= 300) return;
    if (req->body_kind != EGRESS_BODY_PUBLIC || !req->body) return;
    if (!url_path_ends_with(url, "/cache")) return;
    egress_capture_keys_hash(c, req->body, req->body_len);
}

void egress_capture_from_response(EgressCapture *c, const char *url,
                                  const CurlBuf *resp) {
    if (!resp->data || resp->http_code < 200 || resp->http_code >= 300) return;
    if (!url_path_ends_with(url, "/snapshot")) return;
    egress_capture_snapshot(c, (const char *)resp->data, resp->len);
}
