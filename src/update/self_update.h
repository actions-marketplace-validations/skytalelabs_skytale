/*
 * The startup update check: the installed release, where its channel
 * publishes, and the release a channel reply names. It reads
 * <exe_dir>/VERSION; the caller does the fetch and any spawn or exec.
 */
#ifndef SKYTALE_SELF_UPDATE_H
#define SKYTALE_SELF_UPDATE_H

#include <stddef.h>

#include "client_product.h"

#define SKYTALE_RELEASE_URL_BASE SKYTALE_SITE_ORIGIN "/releases"

/* <os>-<arch> for this build. */
void self_update_platform(char *out, size_t out_len);

/* The release in <exe_dir>/VERSION; empty when there is none. */
void self_update_installed(const char *exe_dir, char *out, size_t out_len);

void self_update_url(const char *product, const char *platform, char *out, size_t out_len);

/* The release in a .version body, trailing whitespace stripped. */
void self_update_release_from_body(const char *body, size_t len,
                                   char *out, size_t out_len);

#endif /* SKYTALE_SELF_UPDATE_H */
