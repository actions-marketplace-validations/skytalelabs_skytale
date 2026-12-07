/* Bounded integer parsing that reports failure, unlike atoi: a whole-span
 * form for command-line values and a leading-digits form for embedded ones. */
#ifndef SKYTALE_PARSE_INT_H
#define SKYTALE_PARSE_INT_H

#include <stddef.h>

/* The whole span as a number; -1 for empty input, any non-digit, or past INT_MAX. */
int parse_whole_number(const char *s, size_t len);

/* The leading digits within the span; -1 when there are none or the value
 * passes INT_MAX. Never reads past len. */
int parse_leading_number(const char *s, size_t len);

#endif
