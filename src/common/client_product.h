/*
 * Release identity of the product an executable is built as: executable
 * name, release tarball stem, installer, config path and index header
 * value. The product is a compile-time constant, so the executable never
 * reads its own filename.
 */
#ifndef SKYTALE_CLIENT_PRODUCT_H
#define SKYTALE_CLIENT_PRODUCT_H

#include <stddef.h>
#include <stdio.h>

#include "version.h"

typedef enum {
    CLIENT_PRODUCT_SKYTALE = 1,      /* code-security search */
} ClientProduct;



/* The product's executable, the stem of its release tarball and, with a
 * leading dot, its home directory. */
static inline const char *client_product_name(ClientProduct product) {
    (void)product;
    return "skytale";
}

/* The value sent as X-Skytale-Index; "" sends no header. */
static inline const char *client_product_index(ClientProduct product) {
    (void)product;
    return "skytale";
}

/* Where this build talks to: the API it queries and the site its releases
 * and installer come from. The published hosts unless the build defines
 * others; two builds for different hosts differ in these two strings and
 * nothing else. */
#ifndef SKYTALE_API_ORIGIN
#define SKYTALE_API_ORIGIN "https://api.skytalelabs.com"
#endif
#ifndef SKYTALE_SITE_ORIGIN
#define SKYTALE_SITE_ORIGIN "https://skytalelabs.com"
#endif

/* The one definition of the installer: every update, floor and reinstall
 * message quotes this, so no message can name another script. */
static inline const char *client_install_command(ClientProduct product) {
    (void)product;
    return "curl -sL " SKYTALE_SITE_ORIGIN "/install.sh | bash";
}

/* Where the product's api_key lives, spelled the way a user would type
 * it. Comes from the one definition of the config home, which every
 * helper that writes a key renders from as well. */
static inline const char *client_config_path(ClientProduct product) {
    (void)product;
    return SKYTALE_CLIENT_CONFIG_PATH;
}

/* The one spelling of the out-of-date line, written into out[out_len] with
 * its trailing newline. Two call sites report it, and they must not drift. */
static inline void client_stale_binary_line(ClientProduct product, char *out, size_t out_len) {
    (void)snprintf(out, out_len, "%s: binary out of date -- run: %s\n",
                   client_product_name(product), client_install_command(product));
}

#endif /* SKYTALE_CLIENT_PRODUCT_H */
