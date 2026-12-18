#include "private_io.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

int mkdir_private(const char *path) {
    if (mkdir(path, SKYTALE_PRIVATE_DIR_MODE) == 0) return 0;
    return chmod(path, SKYTALE_PRIVATE_DIR_MODE);
}

int mkdir_private_tree(const char *path) {
    char dir[SKYTALE_PRIVATE_DIR_TREE_BUF];
    if ((size_t)snprintf(dir, sizeof(dir), "%s", path) >= sizeof(dir)) return -1;
    for (char *p = dir + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        (void)mkdir(dir, SKYTALE_PRIVATE_DIR_MODE);   /* EEXIST keeps its mode */
        *p = '/';
    }
    return mkdir_private(dir);
}

int write_private_file(const char *path, const void *bytes, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, SKYTALE_PRIVATE_FILE_MODE);
    if (fd < 0) return -1;
    int ok = fchmod(fd, SKYTALE_PRIVATE_FILE_MODE) == 0;
    ok &= write(fd, bytes, len) == (ssize_t)len;
    ok &= close(fd) == 0;
    return ok - 1;
}
