/*
 * The planner pipe: every message the open host and the closed planner
 * exchange, and the one framing they share.
 *
 * This is the planner's whole interface to the world (planner_sandbox.h
 * closes every other door), so it is the list of what the planner can
 * learn and what it can ask for:
 *
 *   host -> planner
 *     INIT        settings, and 32 random bytes for the result-handle key
 *     WARMUP      Skytale's encrypted index tables and their key
 *     CALL        one tool call or tools/list, as JSON-RPC text
 *     SEARCH_DONE    the decrypted answer to one selector, or the status and
 *                 the start of the body the server refused it with
 *     REKEY_DONE  whether the computation keys were uploaded again
 *
 *   planner -> host
 *     READY       the planner is up
 *     WARMUP_DONE the tables loaded (or not), plus the probe selector the
 *                 host's key check sends
 *     SEARCH         one plaintext selector the host should encrypt and send, once
 *     REKEY       upload the computation keys again
 *     RELOAD      end this call and load the index again
 *     RESULT      the JSON-RPC response text for one call
 *
 * A SEARCH carries numbers, not a request: the host builds the request --
 * URL, headers, identity -- from its own pinned values, encrypts the
 * selector under your key, and sends it through the egress. The planner
 * never names a destination, a header or a byte of the wire.
 *
 * Framing: u32 length of what follows, u8 type, then the fields in order,
 * all little-endian. A frame larger than PLANNER_FRAME_MAX is refused.
 */
#ifndef SKYTALE_PLANNER_PIPE_H
#define SKYTALE_PLANNER_PIPE_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum { PLANNER_PROTO_VERSION = 4 };
#define PLANNER_FRAME_MAX (256u << 20)   /* the warmup is the largest served frame */
enum { PLANNER_KEY_LEN = 32 };

/* Searches the host serves at once: it refuses the one past this. */
#define PLANNER_SEARCHES_IN_FLIGHT 32

/* The most of a refused reply's body a SEARCH_DONE carries. */
#define PLANNER_SEARCH_BODY_MAX 4096

typedef enum {
    PLANNER_INIT = 1,
    PLANNER_WARMUP = 2,
    PLANNER_CALL = 3,
    PLANNER_SEARCH_DONE = 4,   /* 5 was a cancel frame nothing sent: not reused */
    PLANNER_REKEY_DONE = 6,
    PLANNER_READY = 101,
    PLANNER_WARMUP_DONE = 102,
    PLANNER_SEARCH = 103,
    PLANNER_RESULT = 104,
    PLANNER_REKEY = 105,
    PLANNER_RELOAD = 106,
} PlannerMsgType;

/* SEARCH_DONE.status */
typedef enum {
    PLANNER_SEARCH_OK = 0,        /* vec holds the decrypted answer */
    PLANNER_SEARCH_FAILED = 1,    /* tried: http_code (0: no reply) and body say what came back */
    PLANNER_SEARCH_NO_KEYS = 2,   /* not sent: our keys could not be uploaded; err says why */
    PLANNER_SEARCH_REFUSED = 3,   /* not sent: the host would not take it; err says why */
} PlannerSearchStatus;

/* INIT: trace_states (on when SKYTALE_TRACE_STATES is "1") and
 * update_pending (an update has been installed since the host started). */
typedef struct {
    uint32_t proto;
    uint8_t trace_states, update_pending;
    uint8_t mint_key[PLANNER_KEY_LEN];
} PlannerInit;

typedef struct {
    uint8_t key[PLANNER_KEY_LEN];
    const uint8_t *blob;       /* borrowed from the frame */
    uint32_t len;
} PlannerWarmup;

typedef struct {
    int32_t rc;                /* >= 0 when loaded, or < 0 */
    uint32_t sel_len;          /* entries in the selector; 0 when rc < 0 */
    const int64_t *keys_check_sel;   /* borrowed */
} PlannerWarmupDone;

typedef struct {
    uint32_t call_id;
    uint8_t update_pending;
    const char *request;       /* the JSON-RPC line, NUL-terminated, borrowed */
    uint32_t request_len;
} PlannerCall;

typedef struct {
    uint32_t search_id;
    uint32_t sel_len;
    const int64_t *sel;        /* borrowed */
} PlannerSearch;

typedef struct {
    uint32_t search_id;
    uint8_t status;            /* PlannerSearchStatus */
    int32_t http_code;
    int32_t retry_after_s;     /* the Retry-After the reply carried, 0 for none */
    const char *err;           /* NUL-terminated, borrowed; "" unless the search was not sent */
    uint32_t body_len;         /* at most PLANNER_SEARCH_BODY_MAX */
    const uint8_t *body;       /* borrowed; a refused reply's body, as the server sent it */
    uint32_t vec_len;
    const int64_t *vec;        /* borrowed; NULL unless ok */
} PlannerSearchDone;

typedef struct {
    int32_t rc;                /* 0 when the server holds the keys again */
    const char *err;           /* NUL-terminated, borrowed; the refusal when it named one */
} PlannerRekeyDone;

typedef struct {
    uint32_t call_id;
    const char *response;      /* NUL-terminated, borrowed */
    uint32_t response_len;
} PlannerResult;

/* One received frame. `body` is owned by the frame; the decoded views
 * below borrow from it, so they live until planner_frame_free. */
typedef struct {
    uint8_t type;
    uint8_t *body;
    uint32_t len;
} PlannerFrame;

/* The transfer loops under every message: they finish a transfer the
 * kernel delivered short and retry one a signal interrupted. `io` is
 * read(2) / write(2) in production; a test injects a transfer that returns
 * a short count or an EINTR on command, since neither arm is reachable on
 * demand through a real pipe. 0 when the whole buffer moved, -1 on EOF or
 * a transfer error other than EINTR. */
typedef ssize_t (*PlannerReadIo)(int fd, void *buf, size_t n);
typedef ssize_t (*PlannerWriteIo)(int fd, const void *buf, size_t n);
int planner_read_full(int fd, void *buf, size_t n, PlannerReadIo io);
int planner_write_full(int fd, const void *buf, size_t n, PlannerWriteIo io);

/* Read one whole frame from `fd`. 0 on success; -1 on EOF, a short read or
 * a frame over PLANNER_FRAME_MAX. */
int planner_frame_read(int fd, PlannerFrame *f);
void planner_frame_free(PlannerFrame *f);

/* Both ends of the pipe share this one codec, so it holds the planner's
 * writers and readers as well as the host's: the host sends INIT, WARMUP,
 * CALL, SEARCH_DONE and REKEY_DONE and reads the planner -> host messages,
 * and the rest are the planner's half.
 *
 * Writers: each sends one complete frame. 0 on success, -1 on a failed
 * write. */
int planner_send_init(int fd, const PlannerInit *m);
int planner_send_warmup(int fd, const uint8_t key[PLANNER_KEY_LEN], const uint8_t *blob, uint32_t len);
int planner_send_call(int fd, uint32_t call_id, uint8_t update_pending, const char *request, uint32_t len);
int planner_send_search_done(int fd, const PlannerSearchDone *m);
int planner_send_rekey_done(int fd, int32_t rc, const char *err);
int planner_send_ready(int fd);
int planner_send_warmup_done(int fd, const PlannerWarmupDone *m);
int planner_send_search(int fd, const PlannerSearch *m);
int planner_send_result(int fd, uint32_t call_id, const char *response, uint32_t len);
int planner_send_rekey(int fd);
int planner_send_reload(int fd);

/* Decoders over a frame of the matching type: 0 when the body is exactly
 * that message, -1 when it is malformed (wrong type, short, trailing bytes,
 * a string without its terminator). */
int planner_parse_init(const PlannerFrame *f, PlannerInit *m);
int planner_parse_warmup(const PlannerFrame *f, PlannerWarmup *m);
int planner_parse_call(const PlannerFrame *f, PlannerCall *m);
int planner_parse_search_done(const PlannerFrame *f, PlannerSearchDone *m);
int planner_parse_rekey_done(const PlannerFrame *f, PlannerRekeyDone *m);
int planner_parse_warmup_done(const PlannerFrame *f, PlannerWarmupDone *m);
int planner_parse_search(const PlannerFrame *f, PlannerSearch *m);
int planner_parse_result(const PlannerFrame *f, PlannerResult *m);

#endif /* SKYTALE_PLANNER_PIPE_H */
