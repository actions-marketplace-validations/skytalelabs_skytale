/* An exclusive flock on <data_dir>/.lock, held while a process creates
 * shared state (install uuid, secret key, computation key upload), so
 * concurrent processes on one home agree on one key. A crash releases it. */
#ifndef SKYTALE_HOME_LOCK_H
#define SKYTALE_HOME_LOCK_H

#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <unistd.h>

/* The held lock's descriptor, or -1 when the lock file cannot be opened
 * and the caller runs unlocked. */
static inline int home_lock_acquire(const char *data_dir) {
    char path[640];
    (void)snprintf(path, sizeof(path), "%s/.lock", data_dir);
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    (void)flock(fd, LOCK_EX);
    return fd;
}

static inline void home_lock_release(int fd) {
    if (fd >= 0) (void)close(fd);
}

#endif /* SKYTALE_HOME_LOCK_H */
