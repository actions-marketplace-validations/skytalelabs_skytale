/*
 * Automatic client updates: whether they install, only tell, or are off;
 * whether a newer release is published; whether to install it now or in the
 * background; and when a resident MCP server re-checks and re-execs into an
 * installed update.
 */
#ifndef SKYTALE_AUTO_UPDATE_H
#define SKYTALE_AUTO_UPDATE_H

#include <stddef.h>
#include <stdio.h>

#include "update_check.h"

/* How often a resident MCP server asks the channel again. */
#define AUTO_UPDATE_RECHECK_MS (6L * 60 * 60 * 1000)

/* The platform string the deps are asked for, e.g. linux-x86_64. */
#define AUTO_UPDATE_PLATFORM_CAP 32

/* The published release for `platform`; returns 0 when one was read. */
typedef int (*AutoUpdateFetch)(void *ctx, const char *platform, char *out, size_t out_len);
typedef long (*AutoUpdateClock)(void *ctx);

typedef struct {
    AutoUpdateFetch fetch_published;
    /* wait=0 detaches; wait=1 returns the updater's exit status. */
    int (*run_updater)(void *ctx, const char *platform, const char *published, int wait);
    /* Returns only when the exec failed. */
    void (*reexec)(void *ctx);
    AutoUpdateClock now_ms;
    void *ctx;
    /* Notify mode: say that `published` is out. Called once per version. */
    void (*notify)(void *ctx, const char *published);
} AutoUpdateDeps;

typedef struct {
    UpdateCheck check;     /* exe_dir and the VERSION this process started on */
    char platform[AUTO_UPDATE_PLATFORM_CAP];
    long next_check_ms;    /* 0: never re-check (off, or no installed VERSION) */
    int reexec_failed;     /* stop retrying an exec that already failed */
    int notify_only;       /* a newer release is told, never installed */
    char told[UPDATE_CHECK_VERSION_CAP];   /* the release last told, so each is told once */
    AutoUpdateDeps deps;
} AutoUpdate;

typedef enum {
    AUTO_UPDATE_OFF = 0,          /* disabled, or no installed VERSION */
    AUTO_UPDATE_CURRENT,          /* nothing newer, or the channel unreachable */
    AUTO_UPDATE_BACKGROUND,       /* updater detached; takes effect on re-exec */
    AUTO_UPDATE_FOREGROUND_FAILED,
    AUTO_UPDATE_REEXEC_FAILED,
    AUTO_UPDATE_AVAILABLE         /* notify mode: a newer release was told, not installed */
} AutoUpdateOutcome;

typedef enum {
    AUTO_UPDATE_MODE_OFF = 0,
    AUTO_UPDATE_MODE_INSTALL,     /* the default */
    AUTO_UPDATE_MODE_NOTIFY
} AutoUpdateMode;

/* Off when the SKYTALE_NO_UPDATE environment value is set (any value) or the
 * config's auto_update= value is off, false, no or 0; notify when it is
 * notify; install otherwise. */
AutoUpdateMode auto_update_mode(const char *no_update_env, const char *config_value);

/* The startup check. In install mode a `usable` client updates in the
 * background and an unusable one installs in the foreground and re-execs;
 * in notify mode a newer release is told and nothing is installed. */
AutoUpdateOutcome auto_update_start(AutoUpdate *au, const char *exe_dir,
                                    AutoUpdateMode mode, int usable,
                                    const AutoUpdateDeps *deps);

/* Between MCP messages: re-exec into an update installed since startup,
 * else re-check the channel when the interval has passed. */
void auto_update_tick(AutoUpdate *au);

/* 1 when an update has been installed since this process started. */
int auto_update_pending(const AutoUpdate *au);

/* What the process deps need. */
typedef struct {
    const char *product;   /* client_product_name: the binary and tarball updated */
    const char *data_dir;
    const char *exe_dir;
    char *const *argv;
    char *const *envp;     /* the updater's environment: curl and openssl on PATH */
    FILE *err;
} AutoUpdateProcess;

/* The process deps over `proc`, which must outlive them. */
AutoUpdateDeps auto_update_process_deps(const AutoUpdateProcess *proc,
                                        AutoUpdateFetch fetch_published,
                                        AutoUpdateClock now_ms);

#endif /* SKYTALE_AUTO_UPDATE_H */
