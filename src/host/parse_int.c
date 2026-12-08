#include "parse_int.h"

#include <limits.h>

#define DECIMAL_BASE 10

/* A long so the running value can exceed INT_MAX; checked per digit. */
static int accumulate(const char *s, size_t len, size_t *consumed) {
    long value = 0;
    size_t i = 0;
    for (; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') break;
        value = value * DECIMAL_BASE + (s[i] - '0');
        if (value > INT_MAX) return -1;
    }
    *consumed = i;
    return (int)value;
}

int parse_whole_number(const char *s, size_t len) {
    size_t consumed = 0;
    int value = accumulate(s, len, &consumed);
    if (value < 0 || consumed != len || len == 0) return -1;
    return value;
}

int parse_leading_number(const char *s, size_t len) {
    size_t consumed = 0;
    int value = accumulate(s, len, &consumed);
    if (value < 0 || consumed == 0) return -1;
    return value;
}
