#ifndef SKYTALE_CLI_H
#define SKYTALE_CLI_H

#include <stddef.h>
#include <stdio.h>

#include "json_scan.h"
#include "strbuf.h"

/* Skytale's command line. skytale_cli_parse is a pure scan;
 * skytale_cli_validate applies the cross-flag rules; main() dispatches. */
typedef struct {
    int version;                 /* --version */
    int help;                    /* --help, -h */
    int setup;                   /* --setup */
    int repair;                  /* --repair */
    int uninstall;               /* --uninstall */
    int refresh_keys;            /* --refresh-keys */
    int offline;                 /* --offline: no request leaves, no update */
    int check_search;               /* --check-search [N]; bare flag -> 10, absent -> 0 */
    int verify;                  /* --verify */
    /* --verify-release <tarball>: the tarball against its .mldsa signature
     * and the compiled-in key. Answered before any mode, home or request. */
    const char *verify_release;
    int compat;                  /* --compat */
    int usage;                   /* --usage: print the account's allowance */
    const char *signup;          /* --signup <email>: mail a sign-up code */
    const char *signup_code;     /* --signup-code <code>: redeem it for a key */
    /* `search <file|->`: the verb, and the one file it names without a flag.
     * The planner reads which corpus that file is (search_mcp.h). */
    int search;
    const char *file;
    const char *extra_file;      /* a second unflagged file; skytale_cli_validate refuses it */
    /* --files-from <list|->: paths, one per line, each searched as `file` is. */
    const char *files_from;
    /* The MCP `search` tool's arguments, one flag each. A file-valued one is
     * a path or "-"; the host reads it, since the planner can open no file. */
    const char *audit;           /* --dependencies <manifest|diff|-> */
    const char *code;            /* --code <file|->: one source file */
    const char *diff;            /* --diff <file|->: a unified diff */
    const char *base;            /* --base <file|->: the manifest's previous version */
    const char *filename;        /* --filename: the name the format or language is read from */
    const char *language;        /* --language: --code's language */
    const char *symbols;         /* --symbols: the functions the code calls */
    int depth;                   /* --depth <n>; -1 when absent, the planner's own default */
    int thorough;                /* --thorough: every fingerprint, not a sample */
    int data_files;              /* --data-files: check a data file for secrets too */
    int known_answers;           /* --known-answers: the spot checks */
    int json;                    /* --json: --dependencies prints JSON */
    int sarif;                   /* --sarif: --dependencies prints a SARIF 2.1.0 log */
    /* --ci: the search as a CI report, its parts written to the three files below. */
    int ci;
    const char *whole;           /* --whole <file|->: the change with each manifest whole */
    const char *fail_on;         /* --fail-on: which finding exits 1 */
    const char *scope;           /* --scope: changed or all */
    const char *summary_file;    /* --summary-file: the Markdown summary, appended */
    const char *outputs_file;    /* --outputs-file: name=value lines, appended */
    const char *findings_file;   /* --findings-file: the findings note, or removed when clean */
    const char *news;            /* --news <file|->: a stack's names, one a line */
    /* `search news <names...>`: the names themselves, sent as a --news file's lines. */
    int news_verb;
#define SKYTALE_CLI_NEWS_NAMES_MAX 256
    const char *news_names[SKYTALE_CLI_NEWS_NAMES_MAX];
    int news_name_n;
    int news_name_over;          /* a name past the cap; skytale_cli_validate refuses it */
    int digest;                  /* --digest: only the news not shown before, briefly */
    const char *seen;            /* --seen <file>: where the digest remembers what it showed */
/* The digest's memory in the data directory when no --seen names one. */
#define NEWS_SEEN_FILE "news-seen"
    /* What the scan could not read, reported by skytale_cli_validate. */
    const char *missing_value;
    const char *unknown_flag;
} SkytaleCli;

/* The one thing a command line selects. --help and --version are taken by
 * skytale_cli_early_exit before any mode is considered. */
typedef enum {
    SKYTALE_MODE_MCP = 0,   /* no verb, no mode flag: MCP over stdio */
    SKYTALE_MODE_SETUP,
    SKYTALE_MODE_UNINSTALL,
    SKYTALE_MODE_REPAIR,
    SKYTALE_MODE_REFRESH_KEYS,
    SKYTALE_MODE_COMPAT,
    SKYTALE_MODE_VERIFY,
    SKYTALE_MODE_USAGE,
    SKYTALE_MODE_SIGNUP,
    SKYTALE_MODE_SIGNUP_CODE,
    SKYTALE_MODE_CHECK_SEARCH,
    SKYTALE_MODE_AUDIT,
    SKYTALE_MODE_KNOWN_ANSWERS,
    SKYTALE_MODE_COUNT   /* not a mode: how many there are */
} SkytaleMode;

/* How the host sends one search argument to the planner. */
typedef enum {
    SKYTALE_ARG_FILE,    /* the flag's value is a path: the contents go under `arg` */
    /* The MCP tool's path form of a FILE argument; never sent, since the
     * host sends the contents instead. */
    SKYTALE_ARG_PATH,
    SKYTALE_ARG_TEXT,    /* the value goes as it stands */
    SKYTALE_ARG_NUMBER,  /* an int field, sent as a JSON number; -1 is absent */
    SKYTALE_ARG_BOOL,    /* a switch, sent as true when set */
    /* --json, --sarif and --ci all set `format`, written by the host directly. */
    SKYTALE_ARG_FORMAT,
} SkytaleArgKind;

/* One `search` argument on the command line: its MCP name, its flag, and
 * its SkytaleCli field. The one definition of the arguments both share. */
typedef struct {
    const char *arg;
    const char *flag;
    SkytaleArgKind kind;
    size_t offset;
} SkytaleSearchArg;

const SkytaleSearchArg *skytale_cli_search_args(size_t *n);

/* The row for `arg`, or NULL when no flag names it. */
const SkytaleSearchArg *skytale_cli_search_arg_find(const char *arg);

void skytale_cli_parse(int argc, char *argv[], SkytaleCli *cli);

/* The mode `cli` selects; precedence is the declaration order above. */
SkytaleMode skytale_cli_mode(const SkytaleCli *cli);

void skytale_cli_usage(FILE *out);

/* --help, --version and the warning for an unrecognised flag, before any
 * initialisation. Returns 1 when the caller should exit 0. */
int skytale_cli_early_exit(const SkytaleCli *cli, const char *version);

/* 1 when the run is a news search, by --news or by `search news`. */
int skytale_cli_news(const SkytaleCli *cli);

/* 0 when the flags are coherent; -1 with a message in err. */
int skytale_cli_validate(SkytaleCli *cli, char *err, size_t err_len);

/* Reads `path` ("-" for stdin) into `sb`; 0 when it could not be read. */
typedef int (*SkytaleCliFileRead)(const char *path, Strbuf *sb);

/* The planner request for this command line, each argument under its MCP
 * name and each file's contents read via `read_file`. 0 with `bad` naming a
 * path that could not be read. */
int skytale_cli_query_request(Strbuf *req, const SkytaleCli *cli, SkytaleCliFileRead read_file,
                           const char **bad);

/* Prints {"exit_code":N,"report":"...","aside":"..."}: the report to `out`,
 * the aside (findings a JSON or SARIF report cannot carry) to `err`, and
 * returns N; -1 when the answer has another shape. */
int skytale_cli_print_answer(FILE *out, FILE *err, JsonStr doc);

/* One path of a --files-from list. */
typedef void (*SkytaleCliPathVisit)(const char *path, void *ctx);

/* Calls `visit` for each non-blank line of `list`, which it cuts in place;
 * returns how many there were. */
int skytale_cli_each_listed(Strbuf *list, SkytaleCliPathVisit visit, void *ctx);

/* The exit status of two searches together: affected (1) outranks not
 * checked, which outranks clean (0). */
int skytale_cli_worst_exit(int so_far, int next);

/* One string member of that answer, unescaped into caller-freed `text`;
 * 0 when absent. */
int skytale_cli_answer_text(JsonStr doc, const char *name, char **text);


#endif /* SKYTALE_CLI_H */
