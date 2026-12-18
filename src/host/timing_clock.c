#include "timing_clock.h"

#include <stdio.h>

#define TIMING_CLOCK_MS_PER_SEC 1000
#define TIMING_CLOCK_NS_PER_MS 1000000

void timing_clock_init(TimingClock *tc, int enabled) {
    tc->enabled = enabled;
    tc->log = NULL;
    clock_gettime(CLOCK_MONOTONIC, &tc->start);
}

void timing_clock_mark(const TimingClock *tc, const char *what) {
    if (!tc->enabled || !tc->log) return;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    long ms = (now.tv_sec - tc->start.tv_sec) * TIMING_CLOCK_MS_PER_SEC
              + (now.tv_nsec - tc->start.tv_nsec) / TIMING_CLOCK_NS_PER_MS;
    (void)fprintf(tc->log, "timing: %s at %ld ms\n", what, ms);
}
