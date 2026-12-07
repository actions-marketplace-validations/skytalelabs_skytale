/* The share of the plan's allowance used, as a percentage from the
 * X-Skytale-Used-Pct reply header. */
#ifndef SKYTALE_USAGE_HEADERS_H
#define SKYTALE_USAGE_HEADERS_H

typedef struct {
    int seen;                 /* a reply carried the header */
    long used_pct;
} UsageHeaders;

#endif /* SKYTALE_USAGE_HEADERS_H */
