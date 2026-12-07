/* See planner_pipe.h.
 *
 * Layouts keep every int64 array at an 8-byte offset inside the body, so a
 * decoded view can point straight into the malloc'd body without an
 * unaligned read. Both ends run on little-endian targets (x86_64, arm64);
 * the build refuses any other. */
#include "planner_pipe.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "xalloc.h"

#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "planner_pipe: the wire format is little-endian and so is every target it ships for"
#endif

/* The frame header on the wire: a u32 length, then the u8 type. */
enum { PLANNER_LEN_BYTES = 4, PLANNER_HEAD_BYTES = 5 };

/* ---------------------------------------------------------------- io */

/* Both loops take their transfer as a parameter: a short count and an
 * EINTR are the kernel's choice of how to split pipe traffic, not the
 * code's, so a test can only reach those arms by supplying them. */
int planner_read_full(int fd, void *buf, size_t n, PlannerReadIo io) {
    uint8_t *p = buf;
    while (n) {
        ssize_t r = io(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        n -= (size_t)r;
    }
    return 0;
}

int planner_write_full(int fd, const void *buf, size_t n, PlannerWriteIo io) {
    const uint8_t *p = buf;
    while (n) {
        ssize_t w = io(fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int read_full(int fd, void *buf, size_t n) {
    return planner_read_full(fd, buf, n, read);
}

static int write_full(int fd, const void *buf, size_t n) {
    return planner_write_full(fd, buf, n, write);
}

int planner_frame_read(int fd, PlannerFrame *f) {
    uint32_t len;
    *f = (PlannerFrame){0};
    if (read_full(fd, &len, PLANNER_LEN_BYTES) != 0 || len < 1) return -1;
    if (read_full(fd, &f->type, 1) != 0 || len > PLANNER_FRAME_MAX) return -1;
    f->len = len - 1;
    f->body = xmalloc(f->len ? f->len : 1);
    if (f->len && read_full(fd, f->body, f->len) != 0) {
        planner_frame_free(f);
        return -1;
    }
    return 0;
}

void planner_frame_free(PlannerFrame *f) {
    free(f->body);
    *f = (PlannerFrame){0};
}

/* A frame is assembled from up to four pieces: a fixed header, an int64
 * array, and byte payloads or a terminating NUL. */
typedef struct { const void *p; size_t n; } Piece;

/* The length and the type go out in ONE write: as two, a failure between
 * them puts a length on the wire with no type behind it. */
static int send_frame(int fd, uint8_t type, const Piece *pieces, int n) {
    size_t body = 0;
    for (int i = 0; i < n; i++) body += pieces[i].n;
    if (body + 1 > PLANNER_FRAME_MAX) return -1;
    uint32_t len = (uint32_t)(body + 1);
    uint8_t head[PLANNER_HEAD_BYTES];
    memcpy(head, &len, PLANNER_LEN_BYTES);
    head[PLANNER_LEN_BYTES] = type;
    if (write_full(fd, head, sizeof(head)) != 0) return -1;
    for (int i = 0; i < n; i++)
        if (pieces[i].n && write_full(fd, pieces[i].p, pieces[i].n) != 0) return -1;
    return 0;
}

/* ------------------------------------------------------------ writers */

typedef struct { uint32_t proto; uint8_t trace_states, update_pending, pad[2];
                 uint8_t mint_key[PLANNER_KEY_LEN]; } InitWire;
typedef struct { uint8_t key[PLANNER_KEY_LEN]; uint32_t len; uint32_t pad; } WarmupWire;
typedef struct { uint32_t call_id; uint8_t update_pending, pad[3]; uint32_t len; } CallWire;
typedef struct { uint32_t search_id; uint8_t status, pad[3]; int32_t http_code, retry_after_s;
                 uint32_t vec_len, err_len, body_len, pad2; } SearchDoneWire;
typedef struct { int32_t rc; uint32_t err_len; } RekeyDoneWire;
typedef struct { int32_t rc; uint32_t sel_len; } WarmupDoneWire;
typedef struct { uint32_t search_id; uint32_t sel_len; } SearchWire;
typedef struct { uint32_t call_id; uint32_t len; } ResultWire;

_Static_assert(sizeof(SearchDoneWire) % 8 == 0, "SEARCH_DONE's vector must start 8-aligned");
_Static_assert(sizeof(WarmupDoneWire) % 8 == 0, "WARMUP_DONE's selector must start 8-aligned");
_Static_assert(sizeof(SearchWire) % 8 == 0, "SEARCH's selector must start 8-aligned");

static const char NUL = '\0';

int planner_send_init(int fd, const PlannerInit *m) {
    InitWire w = {m->proto, m->trace_states, m->update_pending, {0}, {0}};
    memcpy(w.mint_key, m->mint_key, PLANNER_KEY_LEN);
    Piece p[] = {{&w, sizeof(w)}};
    return send_frame(fd, PLANNER_INIT, p, 1);
}

int planner_send_warmup(int fd, const uint8_t key[PLANNER_KEY_LEN], const uint8_t *blob, uint32_t len) {
    WarmupWire w = {{0}, len, 0};
    memcpy(w.key, key, PLANNER_KEY_LEN);
    Piece p[] = {{&w, sizeof(w)}, {blob, len}};
    return send_frame(fd, PLANNER_WARMUP, p, 2);
}

int planner_send_call(int fd, uint32_t call_id, uint8_t update_pending, const char *request, uint32_t len) {
    CallWire w = {call_id, update_pending, {0}, len};
    Piece p[] = {{&w, sizeof(w)}, {request, len}, {&NUL, 1}};
    return send_frame(fd, PLANNER_CALL, p, 3);
}

int planner_send_search_done(int fd, const PlannerSearchDone *m) {
    const char *err = m->err ? m->err : "";
    uint32_t vec_len = m->status == PLANNER_SEARCH_OK ? m->vec_len : 0;
    if (m->body_len > PLANNER_SEARCH_BODY_MAX) return -1;
    SearchDoneWire w = {m->search_id, m->status, {0}, m->http_code, m->retry_after_s, vec_len,
                     (uint32_t)strlen(err) + 1, m->body_len, 0};
    Piece p[] = {{&w, sizeof(w)}, {m->vec, (size_t)vec_len * 8}, {err, w.err_len},
                 {m->body, m->body_len}};
    return send_frame(fd, PLANNER_SEARCH_DONE, p, 4);
}

int planner_send_rekey_done(int fd, int32_t rc, const char *err) {
    RekeyDoneWire w = {rc, (uint32_t)strlen(err) + 1};
    Piece p[] = {{&w, sizeof(w)}, {err, w.err_len}};
    return send_frame(fd, PLANNER_REKEY_DONE, p, 2);
}

int planner_send_rekey(int fd) { return send_frame(fd, PLANNER_REKEY, NULL, 0); }

int planner_send_reload(int fd) { return send_frame(fd, PLANNER_RELOAD, NULL, 0); }

int planner_send_ready(int fd) {
    uint32_t proto = PLANNER_PROTO_VERSION;
    Piece p[] = {{&proto, 4}};
    return send_frame(fd, PLANNER_READY, p, 1);
}

int planner_send_warmup_done(int fd, const PlannerWarmupDone *m) {
    uint32_t n = m->rc >= 0 ? m->sel_len : 0;
    WarmupDoneWire w = {m->rc, n};
    Piece p[] = {{&w, sizeof(w)}, {m->keys_check_sel, (size_t)n * 8}};
    return send_frame(fd, PLANNER_WARMUP_DONE, p, 2);
}

int planner_send_search(int fd, const PlannerSearch *m) {
    SearchWire w = {m->search_id, m->sel_len};
    Piece p[] = {{&w, sizeof(w)}, {m->sel, (size_t)m->sel_len * 8}};
    return send_frame(fd, PLANNER_SEARCH, p, 2);
}

int planner_send_result(int fd, uint32_t call_id, const char *response, uint32_t len) {
    ResultWire w = {call_id, len};
    Piece p[] = {{&w, sizeof(w)}, {response, len}, {&NUL, 1}};
    return send_frame(fd, PLANNER_RESULT, p, 3);
}

/* ----------------------------------------------------------- decoders */

/* The fixed header of a `type` frame, or NULL when the frame is another
 * type or too short to hold it. */
static const void *header(const PlannerFrame *f, uint8_t type, size_t n) {
    return f->type == type && f->len >= n ? f->body : NULL;
}

/* `n` bytes ending in a NUL and nothing after: a borrowed C string. */
static int string_tail(const PlannerFrame *f, size_t at, uint32_t n, const char **out) {
    if ((size_t)f->len != at + n + 1 || f->body[at + n] != '\0') return -1;
    *out = (const char *)f->body + at;
    return 0;
}

int planner_parse_init(const PlannerFrame *f, PlannerInit *m) {
    const InitWire *w = header(f, PLANNER_INIT, sizeof(InitWire));
    if (!w || f->len != sizeof(InitWire)) return -1;
    *m = (PlannerInit){w->proto, w->trace_states, w->update_pending, {0}};
    memcpy(m->mint_key, w->mint_key, PLANNER_KEY_LEN);
    return 0;
}

int planner_parse_warmup(const PlannerFrame *f, PlannerWarmup *m) {
    const WarmupWire *w = header(f, PLANNER_WARMUP, sizeof(WarmupWire));
    if (!w || (size_t)f->len != sizeof(WarmupWire) + w->len) return -1;
    memcpy(m->key, w->key, PLANNER_KEY_LEN);
    m->blob = f->body + sizeof(WarmupWire);
    m->len = w->len;
    return 0;
}

int planner_parse_call(const PlannerFrame *f, PlannerCall *m) {
    const CallWire *w = header(f, PLANNER_CALL, sizeof(CallWire));
    if (!w) return -1;
    m->call_id = w->call_id;
    m->update_pending = w->update_pending;
    m->request_len = w->len;
    return string_tail(f, sizeof(CallWire), w->len, &m->request);
}

int planner_parse_search_done(const PlannerFrame *f, PlannerSearchDone *m) {
    const SearchDoneWire *w = header(f, PLANNER_SEARCH_DONE, sizeof(SearchDoneWire));
    if (!w || w->err_len < 1 || w->body_len > PLANNER_SEARCH_BODY_MAX) return -1;
    size_t vec_bytes = (size_t)w->vec_len * 8;
    if ((size_t)f->len != sizeof(SearchDoneWire) + vec_bytes + w->err_len + w->body_len) return -1;
    if ((w->status == PLANNER_SEARCH_OK) != (w->vec_len > 0)) return -1;
    const char *err = (const char *)f->body + sizeof(SearchDoneWire) + vec_bytes;
    if (err[w->err_len - 1] != '\0') return -1;
    *m = (PlannerSearchDone){
        .search_id = w->search_id, .status = w->status, .http_code = w->http_code,
        .retry_after_s = w->retry_after_s, .err = err, .body_len = w->body_len,
        .body = w->body_len ? (const uint8_t *)err + w->err_len : NULL, .vec_len = w->vec_len,
        .vec = w->vec_len ? (const int64_t *)(f->body + sizeof(SearchDoneWire)) : NULL};
    return 0;
}

int planner_parse_rekey_done(const PlannerFrame *f, PlannerRekeyDone *m) {
    const RekeyDoneWire *w = header(f, PLANNER_REKEY_DONE, sizeof(RekeyDoneWire));
    if (!w || w->err_len < 1) return -1;
    m->rc = w->rc;
    return string_tail(f, sizeof(RekeyDoneWire), w->err_len - 1, &m->err);
}

int planner_parse_warmup_done(const PlannerFrame *f, PlannerWarmupDone *m) {
    const WarmupDoneWire *w = header(f, PLANNER_WARMUP_DONE, sizeof(WarmupDoneWire));
    if (!w || (size_t)f->len != sizeof(WarmupDoneWire) + (size_t)w->sel_len * 8) return -1;
    const int64_t *sel = (const int64_t *)(f->body + sizeof(WarmupDoneWire));
    *m = (PlannerWarmupDone){w->rc, w->sel_len, w->sel_len ? sel : NULL};
    return 0;
}

int planner_parse_search(const PlannerFrame *f, PlannerSearch *m) {
    const SearchWire *w = header(f, PLANNER_SEARCH, sizeof(SearchWire));
    if (!w || w->sel_len == 0) return -1;
    if ((size_t)f->len != sizeof(SearchWire) + (size_t)w->sel_len * 8) return -1;
    *m = (PlannerSearch){w->search_id, w->sel_len, (const int64_t *)(f->body + sizeof(SearchWire))};
    return 0;
}

int planner_parse_result(const PlannerFrame *f, PlannerResult *m) {
    const ResultWire *w = header(f, PLANNER_RESULT, sizeof(ResultWire));
    if (!w) return -1;
    m->call_id = w->call_id;
    m->response_len = w->len;
    return string_tail(f, sizeof(ResultWire), w->len, &m->response);
}
