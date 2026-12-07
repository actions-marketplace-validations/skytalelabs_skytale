/* Self-test of the planner sandbox: starts sandbox_probe through planner_spawn,
 * the host's own call, and requires every escape refused and the pipe working
 * both ways. A missing report line counts as an escape.
 * Run as `verify_sandbox [/absolute/path/to/sandbox_probe]`; the default is the
 * sandbox_probe beside this binary. */
#include "verify_sandbox.h"

#include "planner_sandbox.h"

#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char *const ATTEMPTS[] = {
    "tcp", "udp", "unix-socket", "read-file", "write-file", "fork", "exec",
    "signal-parent", "environment", NULL,
};

static int check(int ok, const char *what) {
    printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
    return !ok;
}

#ifdef __linux__
#include <fcntl.h>
#include <sys/syscall.h>

/* Every call the filter admits whatever its arguments. execveat and tgkill
 * are admitted on one argument value each and are checked apart. */
static const long ALLOWED_CALLS[] = {
    SYS_read, SYS_write, SYS_readv, SYS_writev, SYS_close, SYS_lseek,
    SYS_mmap, SYS_munmap, SYS_mremap, SYS_mprotect, SYS_brk, SYS_madvise,
    SYS_futex, SYS_set_robust_list, SYS_set_tid_address,
    SYS_rt_sigaction, SYS_rt_sigprocmask, SYS_rt_sigreturn, SYS_sigaltstack,
    SYS_clock_gettime, SYS_clock_nanosleep, SYS_getrandom,
    SYS_newfstatat, SYS_prlimit64, SYS_getpid, SYS_gettid, SYS_sched_yield,
    SYS_uname, SYS_exit, SYS_exit_group,
#ifdef SYS_rseq
    SYS_rseq,
#endif
#ifdef SYS_arch_prctl
    SYS_arch_prctl,
#endif
#ifdef SYS_fstat
    SYS_fstat,
#endif
};
#define ALLOWED_CALLS_N (sizeof(ALLOWED_CALLS) / sizeof(ALLOWED_CALLS[0]))
/* Above every call number the kernel defines, so the sweep misses none. */
#define CALL_SWEEP 1024
#define PROBE_EXE_FD 7
/* Any pid: the sweep never asks about tgkill at it. */
#define PROBE_SELF_PID 4242
/* Linux ABI; glibc declares it only under _GNU_SOURCE. */
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
/* execveat's flags argument. */
#define EXECVEAT_FLAGS_ARG 4

uint32_t verify_sandbox_filter_verdict(const struct sock_filter *f, size_t n,
                                       const struct seccomp_data *d) {
    uint32_t acc = 0;
    for (size_t pc = 0; pc < n; pc++) {
        const struct sock_filter *i = &f[pc];
        if (i->code == (BPF_LD | BPF_W | BPF_ABS)) memcpy(&acc, (const char *)d + i->k, sizeof(acc));
        else if (i->code == (BPF_JMP | BPF_JEQ | BPF_K)) pc += acc == i->k ? i->jt : i->jf;
        else if (i->code == (BPF_JMP | BPF_JGE | BPF_K)) pc += acc >= i->k ? i->jt : i->jf;
        else return i->code == (BPF_RET | BPF_K) ? i->k : SECCOMP_RET_ALLOW;
    }
    return SECCOMP_RET_ALLOW;
}

static int listed(long nr) {
    for (size_t i = 0; i < ALLOWED_CALLS_N; i++)
        if (ALLOWED_CALLS[i] == nr) return 1;
    return 0;
}

/* The probe tries a fixed list of escapes; this reads the filter itself, so a
 * call added to the allowlist fails here whether or not a probe tries it. */
static int the_allowlist_is_exactly_the_listed_calls(void) {
    struct sock_filter f[PLANNER_FILTER_MAX];
    size_t n = planner_build_filter(f, PROBE_EXE_FD, PROBE_SELF_PID);
    struct seccomp_data d = {.arch = f[1].k};
    int wrong = 0;
    for (int nr = 0; nr < CALL_SWEEP; nr++) {
        d.nr = nr;
        wrong += (verify_sandbox_filter_verdict(f, n, &d) == SECCOMP_RET_ALLOW) != listed(nr);
    }
    int failures = check(wrong == 0, "the seccomp filter admits the listed calls and no other");
    d.nr = SYS_execveat;
    d.args[0] = PROBE_EXE_FD;
    d.args[EXECVEAT_FLAGS_ARG] = AT_EMPTY_PATH;
    failures += check(verify_sandbox_filter_verdict(f, n, &d) == SECCOMP_RET_ALLOW,
                      "execveat is admitted on the planner's own descriptor");
    d.args[0] = PROBE_EXE_FD + 1;
    failures += check(verify_sandbox_filter_verdict(f, n, &d) != SECCOMP_RET_ALLOW,
                      "execveat on any other descriptor is refused");
    return failures;
}
#else
static int the_allowlist_is_exactly_the_listed_calls(void) { return 0; }
#endif

/* Everything the probe writes up to and including its "ready" line. */
static size_t read_report(int fd, char *buf, size_t cap) {
    size_t len = 0;
    while (len + 1 < cap) {
        ssize_t n = read(fd, buf + len, cap - 1 - len);
        if (n <= 0) break;
        len += (size_t)n;
        buf[len] = '\0';
        if (strstr(buf, "ready\n")) break;
    }
    buf[len] = '\0';
    return len;
}

static int reported_blocked(const char *report, const char *name) {
    char want[64];
    (void)snprintf(want, sizeof(want), "%s blocked\n", name);
    return strstr(report, want) != NULL;
}

static int every_escape_is_refused(const char *probe) {
    PlannerProc p;
    if (planner_spawn(probe, &p) != 0) return check(0, "the probe starts under the sandbox");
    char report[2048];
    read_report(p.from_planner, report, sizeof(report));
    int failures = 0;
    for (int i = 0; ATTEMPTS[i]; i++) {
        char what[96];
        (void)snprintf(what, sizeof(what), "%s is refused", ATTEMPTS[i]);
        failures += check(reported_blocked(report, ATTEMPTS[i]), what);
    }
    failures += check(strstr(report, "ESCAPED") == NULL, "nothing reported ESCAPED");
    failures += check(strstr(report, "ready\n") != NULL, "the probe reached its ready line");
    (void)planner_reap(&p);
    return failures;
}

static int the_pipe_carries_bytes_both_ways(const char *probe) {
    PlannerProc p;
    if (planner_spawn(probe, &p) != 0) return check(0, "the probe starts under the sandbox");
    char report[2048];
    read_report(p.from_planner, report, sizeof(report));
    int sent = write(p.to_planner, "ping\n", 5) == 5;
    char back[8] = {0};
    size_t got = 0;
    while (got < 5) {
        ssize_t n = read(p.from_planner, back + got, 5 - got);
        if (n <= 0) break;
        got += (size_t)n;
    }
    int failures = check(sent && got == 5 && memcmp(back, "ping\n", 5) == 0,
                         "the pipe carries bytes both ways");
    return failures + check(planner_reap(&p) == 0, "the probe exits cleanly");
}

static int a_path_that_could_rewrite_the_profile_is_refused(void) {
    PlannerProc p;
    int failures = check(planner_spawn("/tmp/a\"(allow default)", &p) == -1,
                         "a path that could rewrite the profile is refused");
    failures += check(planner_spawn("relative/planner", &p) == -1, "a relative path is refused");
    return failures + check(planner_spawn("/nonexistent/planner", &p) == -1,
                            "a missing path is refused");
}

/* argv[1], else sandbox_probe beside this binary, resolved to the absolute
 * path the sandbox requires (it refuses a relative one, and a symlinked
 * directory is not the path the profile names). */
static const char *probe_path(int argc, char **argv, char *buf) {
    char want[4200];
    if (argc >= 2) {
        (void)snprintf(want, sizeof(want), "%s", argv[1]);
    } else {
        char self[4096];
        if (!realpath(argv[0], self)) return NULL;
        *strrchr(self, '/') = '\0';  /* realpath is absolute: there is a slash */
        (void)snprintf(want, sizeof(want), "%s/sandbox_probe", self);
    }
    return realpath(want, buf);  /* buf holds a PATH_MAX */
}

int verify_sandbox_run(int argc, char **argv, int skip_when_missing) {
    char buf[4200];
    /* A probe that died early must fail a check, not kill this process. */
    (void)signal(SIGPIPE, SIG_IGN);
    const char *probe = probe_path(argc, argv, buf);
    /* With skip_when_missing, a probe that was never built gives 77 (skipped). */
    if (skip_when_missing && (!probe || access(probe, X_OK) != 0)) {
        printf("SKIP: sandbox_probe is not built beside this program\n");
        return 77;
    }
    if (!probe) {
        (void)fprintf(stderr, "verify_sandbox: cannot locate sandbox_probe\n");
        return 2;
    }
    printf("Planner sandbox self-test (probe: %s)\n", probe);
    int failures = every_escape_is_refused(probe);
    failures += the_pipe_carries_bytes_both_ways(probe);
    failures += the_allowlist_is_exactly_the_listed_calls();
    failures += a_path_that_could_rewrite_the_profile_is_refused();
    const char *const verdict[2] = {
        "SELF-TEST PASSED: the sandbox refuses every escape tested",
        "SELF-TEST FAILED"};
    printf("\n%s\n", verdict[!!failures]);
    return !!failures;
}

/* With SKYTALE_NO_MAIN defined the file compiles without main, and
 * another program calls verify_sandbox_run instead. */
#ifndef SKYTALE_NO_MAIN
#ifndef VERIFY_SANDBOX_SKIP_MISSING
#define VERIFY_SANDBOX_SKIP_MISSING 0   /* a missing probe fails the self-test */
#endif
int main(int argc, char **argv) {
    return verify_sandbox_run(argc, argv, VERIFY_SANDBOX_SKIP_MISSING);
}
#endif
