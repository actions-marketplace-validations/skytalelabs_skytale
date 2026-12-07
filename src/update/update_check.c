#include "update_check.h"

#include "self_update.h"

#include <string.h>

static void copy_truncated(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

void update_check_init(UpdateCheck *u, const char *exe_dir,
                       const char *startup_version) {
    copy_truncated(u->exe_dir, sizeof(u->exe_dir), exe_dir);
    copy_truncated(u->startup_version, sizeof(u->startup_version), startup_version);
}

int update_check_pending(const UpdateCheck *u) {
    if (!u->exe_dir[0] || !u->startup_version[0]) return 0;
    char ver[UPDATE_CHECK_VERSION_CAP];
    self_update_installed(u->exe_dir, ver, sizeof(ver));
    return ver[0] && strcmp(ver, u->startup_version) != 0;
}
