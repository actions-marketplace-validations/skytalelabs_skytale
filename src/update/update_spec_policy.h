/* Which product and directories the self-update script may be rendered for.
 * The directories come from the environment and the executable path and
 * land in single-quoted shell strings, so each must be absolute with no
 * single quote or control byte. The product must equal this build's own.
 */
#ifndef SKYTALE_UPDATE_SPEC_POLICY_H
#define SKYTALE_UPDATE_SPEC_POLICY_H

#include <string.h>

#include "client_product.h"

/* The one release this executable may update to: its own. */
static inline int update_product_allowed(const char *product) {
    return product && strcmp(product, client_product_name(SKYTALE_PRODUCT)) == 0;
}

/* The printable ASCII range: everything below SPACE and DEL itself is a
 * control byte. */
#define ASCII_SPACE 0x20
#define ASCII_DEL 0x7f

/* An absolute path that cannot leave its single quotes. */
static inline int update_dir_allowed(const char *dir) {
    if (!dir || dir[0] != '/') return 0;
    for (const unsigned char *p = (const unsigned char *)dir; *p; p++)
        if (*p == '\'' || *p < ASCII_SPACE || *p == ASCII_DEL) return 0;
    return 1;
}

#endif /* SKYTALE_UPDATE_SPEC_POLICY_H */
