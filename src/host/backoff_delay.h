/* Exponential retry backoff with jitter. The jitter comes from a caller-seeded
 * xorshift32 state and affects only sleep duration, never a byte on the wire. */
#ifndef BACKOFF_DELAY_H
#define BACKOFF_DELAY_H

#include <stdint.h>

typedef struct {
    uint32_t state;
} BackoffDelay;

/* A zero seed is folded away: xorshift32 is stuck at zero forever. */
void backoff_delay_init(BackoffDelay *b, uint32_t seed);

/* 200ms doubled per attempt (capped at attempt 4) plus 0-199ms jitter.
 * Advances *b. */
int backoff_delay_ms(BackoffDelay *b, int attempt);

void backoff_delay_sleep(BackoffDelay *b, int attempt);

/* The real sleep behind an injected sleep_ms dependency. ctx is unused. */
void backoff_delay_usleep(void *ctx, int ms);

#endif
