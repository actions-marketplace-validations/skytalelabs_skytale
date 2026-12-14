/* The host's end of the planner pipe. The host sends INIT (switches, a fresh
 * 32-byte result-handle key), then one WARMUP per snapshot, only between calls.
 * The planner answers READY, and WARMUP_DONE with the key-check selector,
 * which the host keeps. A SEARCH in flight when a WARMUP goes out is queued here. */
#ifndef SKYTALE_PLANNER_LINK_H
#define SKYTALE_PLANNER_LINK_H

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>

#include "planner_exit.h"
#include "planner_pipe.h"
#include "planner_sandbox.h"

/* Searches the planner may have outstanding during a warmup load: all it may have in flight. */
#define PLANNER_LINK_QUEUE PLANNER_SEARCHES_IN_FLIGHT

/* Frames the reader thread may hold before the planner is judged to be
 * flooding the host. */
#define PLANNER_INBOX_CAP 64

typedef struct {
    uint32_t search_id;
    uint32_t sel_len;
    int64_t *sel;               /* malloc'd; the consumer frees it */
} QueuedSearch;

/* The calls the link makes on the system, so a caller may supply its own.
 * planner_link_start uses PLANNER_LINK_SYSTEM. */
typedef struct {
    void *(*alloc)(size_t n);
    int (*dup_fd)(int fd);
    int (*start_thread)(pthread_t *t, void *(*main)(void *), void *arg);
    int (*spawn)(const char *path, PlannerProc *out);
    int (*reap)(PlannerProc *p);
} PlannerLinkOps;

extern const PlannerLinkOps PLANNER_LINK_SYSTEM;

typedef struct {
    PlannerLinkOps ops;
    PlannerProc proc;
    int alive;
    char path[PLANNER_PATH_MAX];
    PlannerInit init;           /* mint_key is replaced by a fresh one on a restart */
    int (*entropy)(uint8_t *out, size_t len);
    uint32_t sel_len;           /* entries in the key-check selector; 0 until a load succeeded */
    int64_t *keys_check_sel;
    QueuedSearch queue[PLANNER_LINK_QUEUE];
    int queued;
    /* One thread reads everything the planner writes into this inbox, so neither
     * side blocks on a full pipe (a search's selector and its answer are each
     * 65536 bytes, more than a pipe holds). */
    pthread_t reader;
    int reader_running;
    int reader_fd;
    pthread_mutex_t lock;
    pthread_cond_t arrived;
    PlannerFrame inbox[PLANNER_INBOX_CAP];
    int inbox_head, inbox_n;
    int inbox_closed;           /* EOF, a bad frame stream, or an overflow */
    /* Why the planner last went away: what closed the pipe, the last frame read
     * and the reap status. It survives a restart. */
    PlannerExit last_exit;
} PlannerLink;

/* Start `path` sandboxed and send INIT; 0 once it answers READY, else -1. SIGPIPE
 * is ignored, so a dead planner fails a write and the host keeps running. */
int planner_link_start(PlannerLink *l, const char *path, const PlannerInit *init,
                       int (*entropy)(uint8_t *out, size_t len));

/* planner_link_start over `ops`. */
int planner_link_start_with(PlannerLink *l, const char *path, const PlannerInit *init,
                            int (*entropy)(uint8_t *out, size_t len), const PlannerLinkOps *ops);

/* Send the encrypted warmup; 0 once the whole blob is in the pipe, so the
 * caller can free it before awaiting the verdict, else -1. */
int planner_link_send_warmup(PlannerLink *l, const uint8_t key[PLANNER_KEY_LEN],
                             const uint8_t *blob, uint32_t len);

/* The planner's verdict on the warmup it was sent: its rc (>= 0 when loaded),
 * or -1 when it is gone or answered out of turn. Refreshes the selectors. */
int planner_link_await_warmup(PlannerLink *l);

/* The next frame the planner sent, waiting up to timeout_ms (< 0: as long
 * as it takes). 1 with *f filled (the caller frees it), 0 on timeout, -1
 * once the planner is gone and nothing is left to read. */
int planner_link_next_frame(PlannerLink *l, PlannerFrame *f, int timeout_ms);

/* Next queued search into *out (the caller frees out->sel); 1 if there was one. */
int planner_link_take_queued(PlannerLink *l, QueuedSearch *out);

/* Reap the planner, leaving the status it died with on `last_exit`. */
void planner_link_stop(PlannerLink *l);

/* Reap and start again with a fresh handle key. 0 when the new planner is
 * up; it holds no warmup until one is loaded into it. */
int planner_link_revive(PlannerLink *l);

#endif /* SKYTALE_PLANNER_LINK_H */
