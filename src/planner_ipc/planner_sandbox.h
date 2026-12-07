/* The planner sandbox: how the open host starts the closed planner, fixing what it
 * can do before its first instruction runs.
 *   - stdin and stdout are a pipe to the host; every other descriptor but stderr is closed;
 *   - the environment is empty: no API key, no home directory, no paths;
 *   - Linux: a seccomp allowlist (planner_build_filter) of memory, clock, random, I/O on
 *     held descriptors, tgkill at its own pid and one execveat of itself. Every other
 *     system call fails with EPERM: no file opens, sockets, processes or shared
 *     libraries, so the Linux planner is linked statically;
 *   - macOS: a Seatbelt profile allows only executing and reading the planner, the
 *     system libraries, the random devices and sysctl values;
 *   - resource limits cap file writes and new processes at zero as a second wall;
 *     SIGXFSZ is ignored, so a write to a file-backed stderr fails with EFBIG.
 * The planner sees only what the host sends and can say only which selectors to
 * encrypt and send, and an answer's text. verify_sandbox.c checks these refusals. */
#ifndef SKYTALE_PLANNER_SANDBOX_H
#define SKYTALE_PLANNER_SANDBOX_H

#include <stddef.h>
#include <sys/resource.h>
#include <sys/types.h>
#ifdef __linux__
#include <linux/filter.h>
#endif

typedef struct {
    pid_t pid;
    int to_planner;     /* the host writes requests here: the planner's stdin */
    int from_planner;   /* the host reads replies here: the planner's stdout */
    /* waitpid's raw status, -1 until reaped; it tells a crash from a clean exit. */
    int wait_status;
} PlannerProc;

/* Start `path` sandboxed. 0 on success with `out` filled; -1 when the path
 * is unusable or the process could not be started. A sandbox that cannot
 * be applied never runs the planner: the child exits instead. */
int planner_spawn(const char *path, PlannerProc *out);

/* Close both pipe ends and wait for the planner; its exit status, or -1.
 * Leaves waitpid's whole status on `p->wait_status`. */
int planner_reap(PlannerProc *p);

/* The policy is computed in the parent by the pure functions and plan below; the
 * child between fork and exec only applies it, through ChildOps (bare libc when shipped). */

#define PLANNER_PATH_MAX 1024
#define PLANNER_FD_CEILING_MAX 65536

/* The planner's path may be embedded in the macOS profile, so one that
 * could close the string or start a new form is refused, not escaped. */
int planner_path_is_plain(const char *path);

/* Descriptors 3 .. ceiling-1 are closed in the child; `open_max` is
 * sysconf(_SC_OPEN_MAX), possibly -1 or huge. */
int planner_close_ceiling(long open_max);

#ifdef __linux__
#define PLANNER_FILTER_MAX 96

/* Fill `out` with the seccomp program for a planner whose executable is
 * open as `exe_fd` and whose process id is `self`; returns its length. */
size_t planner_build_filter(struct sock_filter out[PLANNER_FILTER_MAX], int exe_fd, pid_t self);

/* Load `f` as the process's filter after no_new_privs and a parent-death
 * kill, through `prctl_fn`. 0, or -1 when any step is refused. */
int planner_install_filter(struct sock_filter *f, size_t n, int (*prctl_fn)(int, ...));
#else
/* The Seatbelt profile for `path` into `out`; its length, or 0 when the
 * path is longer than PLANNER_PATH_MAX or `cap` is too small. */
size_t planner_build_profile(char *out, size_t cap, const char *path);
#define PLANNER_PROFILE_CAP (3 * PLANNER_PATH_MAX + 1024)
#endif

typedef struct {
    const char *path;
    int stdin_fd, stdout_fd;          /* pipe ends that become 0 and 1 */
    int pid_read_fd, pid_write_fd;    /* the pipe that carries the child's pid */
    int close_ceiling;
#ifndef __linux__
    const char *launcher;             /* sandbox-exec */
    char profile[PLANNER_PROFILE_CAP];
#endif
} ChildPlan;

typedef struct {
    int (*dup2_fn)(int, int);
    ssize_t (*read_fn)(int, void *, size_t);
    int (*close_fn)(int);
    int (*limit_fn)(int resource, const struct rlimit *lim);
    int (*ignore_fn)(int sig);
    int (*exec_fn)(const ChildPlan *plan, int exe_fd);   /* returns only on failure */
    int (*pipe_fn)(int fds[2]);
    pid_t (*fork_fn)(void);
    void (*exit_fn)(int code);
#ifdef __linux__
    int (*open_exe_fn)(const char *path);
    int (*prctl_fn)(int, ...);
#endif
} ChildOps;

extern const ChildOps planner_real_ops;

/* The child's whole job; returns the exit code it dies with (126 when a
 * step of the sandbox failed, 127 when exec did). Never returns 0. */
int planner_run_child(const ChildPlan *plan, const ChildOps *ops);

/* planner_spawn over a given table of system calls. */
int planner_spawn_with(const char *path, PlannerProc *out, const ChildOps *ops);

#endif /* SKYTALE_PLANNER_SANDBOX_H */
