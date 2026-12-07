/* Phase timestamps on stderr when timing is on. The caller passes the switch
 * (SKYTALE_TIMING, read once at startup). */
#ifndef TIMING_CLOCK_H
#define TIMING_CLOCK_H

#include <stdio.h>
#include <time.h>

typedef struct {
    int enabled;
    struct timespec start;
    FILE *log;                  /* where marks go; NULL prints nothing */
} TimingClock;


/* Takes the baseline every later mark is measured against. */
void timing_clock_init(TimingClock *tc, int enabled);

/* "timing: <what> at <ms> ms" on tc->log; nothing when disabled or unlogged.
 * The caller sets tc->log after init (timing_clock_init clears it). */
void timing_clock_mark(const TimingClock *tc, const char *what);

#endif /* TIMING_CLOCK_H */
