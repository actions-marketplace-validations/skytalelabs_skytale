/* Why the planner is no longer there, in words: it crashed, was killed for memory,
 * was refused a system call by the sandbox, exited, or flooded the host. Decodes
 * the PlannerExit the link records (planner_link.h); reads nothing itself. */
#ifndef SKYTALE_PLANNER_EXIT_H
#define SKYTALE_PLANNER_EXIT_H

#include <stddef.h>
#include <stdint.h>

/* What ended the host's read of the planner's pipe. */
typedef enum {
    PLANNER_CLOSE_OPEN = 0,     /* nothing has: the link is live */
    PLANNER_CLOSE_STREAM_END,   /* the planner's frames stopped coming */
    PLANNER_CLOSE_FLOOD,        /* it sent more unread frames than the inbox holds */
} PlannerCloseCause;

/* Everything the host learns about a planner that stopped. */
typedef struct {
    PlannerCloseCause cause;
    int wait_status;            /* waitpid's raw status, or -1 when it was not reaped */
    uint8_t last_type;          /* the last frame type the host read; 0 when none */
} PlannerExit;

/* The name of the signal that kills a planner, or NULL for one that has
 * no bearing on a planner and is better read as a number. */
const char *planner_exit_signal_name(int sig);

/* The protocol name of a frame the planner sends. */
const char *planner_exit_frame_name(uint8_t type);

/* Append " (<why>)" to the message already in `out`, which holds at most
 * `cap` bytes including its terminator. Writes nothing while the link is
 * open. */
void planner_exit_append(const PlannerExit *e, char *out, size_t cap);

#endif /* SKYTALE_PLANNER_EXIT_H */
