/* Mid-session update detection: a VERSION file that no longer matches the
 * one read at startup means an update was installed. */
#ifndef UPDATE_CHECK_H
#define UPDATE_CHECK_H

#define UPDATE_CHECK_DIR_CAP 512
#define UPDATE_CHECK_VERSION_CAP 64

typedef struct {
    char exe_dir[UPDATE_CHECK_DIR_CAP];
    char startup_version[UPDATE_CHECK_VERSION_CAP];
} UpdateCheck;

/* Both strings are truncated to fit. An empty version disables the check. */
void update_check_init(UpdateCheck *u, const char *exe_dir,
                       const char *startup_version);

/* 1 when the on-disk VERSION differs from the startup one; 0 when anything
 * is missing. */
int update_check_pending(const UpdateCheck *u);

#endif
