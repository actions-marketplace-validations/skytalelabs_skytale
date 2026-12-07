/* Owner-only creation under the data directory, which holds the FHE secret
 * key and install uuid. Each create is followed by a chmod, which also
 * tightens a path that already existed with a looser mode. */
#ifndef SKYTALE_PRIVATE_IO_H
#define SKYTALE_PRIVATE_IO_H

#include <stdio.h>

#define SKYTALE_PRIVATE_DIR_MODE  0700
#define SKYTALE_PRIVATE_DIR_TREE_BUF 4096

/* Create the directory owner-only, or tighten it if it already exists. */
int mkdir_private(const char *path);

/* mkdir_private, creating missing parents owner-only first; an existing
 * parent keeps its mode. */
int mkdir_private_tree(const char *path);

#endif /* SKYTALE_PRIVATE_IO_H */
