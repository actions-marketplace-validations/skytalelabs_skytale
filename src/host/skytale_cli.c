/* Skytale's command line: flags, mode, planner request and printed
 * answer. Opens no file; the reader and streams are injected. */
#include "skytale_cli.h"

#include "client_product.h"
#include "json_walk.h"
#include "parse_int.h"
#include "version.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* One row per flag, so the parser and the help text cannot drift apart. */
typedef enum {
    FLAG_SET,      /* presence sets the int to 1 */
    FLAG_STR,      /* takes the next token */
    FLAG_NUM,      /* takes the next token as a number, 0 included */
    FLAG_COUNT,    /* optional number; bare flag means `bare` */
} FlagKind;

typedef struct {
    const char *name;
    const char *alias;
    FlagKind kind;
    size_t offset;
    int bare;
    const char *arg;
    const char *help;
} FlagSpec;

#define SEARCH_VERB "search"
/* `search news <names...>`: the word after the verb that makes it a news search. */
#define NEWS_WORD "news"

#define FLAG_AT(cli, spec, type) (*(type *)((char *)(cli) + (spec)->offset))
#define OFF(field) offsetof(SkytaleCli, field)

static const FlagSpec FLAGS[] = {
    {"--help", "-h", FLAG_SET, OFF(help), 0, NULL, "print this list and exit"},
    {"--version", NULL, FLAG_SET, OFF(version), 0, NULL, "print version and protocol, then exit"},
    {"--dependencies", NULL, FLAG_STR, OFF(audit), 0, "<manifest|diff|->",
     "search: this file is the manifest, lockfile or SBOM"},
    {"--code", NULL, FLAG_STR, OFF(code), 0, "<file|->",
     "search: this file is the source file"},
    {"--diff", NULL, FLAG_STR, OFF(diff), 0, "<file|->",
     "search: this file is the unified diff"},
    {"--files-from", NULL, FLAG_STR, OFF(files_from), 0, "<list|->",
     "search every file the list names, one path per line, in one run"},
    {"--filename", NULL, FLAG_STR, OFF(filename), 0, "<name>",
     "the name the format or the language is read from; for a file read on stdin"},
    {"--language", NULL, FLAG_STR, OFF(language), 0, "<lang>",
     "--code only: python, javascript, rust, c or cpp; read off --filename when absent"},
    {"--symbols", NULL, FLAG_STR, OFF(symbols), 0, "<list>",
     "package.symbol names the code calls; advisories naming only others come back unreachable"},
    {"--base", NULL, FLAG_STR, OFF(base), 0, "<file|->",
     "the manifest's previous version: only the pins it does not hold are searched"},
    {"--depth", NULL, FLAG_NUM, OFF(depth), 0, "<n>",
     "levels to follow past the pins the file names (0 to 8, 2 by default)"},
    {"--thorough", NULL, FLAG_SET, OFF(thorough), 0, NULL,
     "--code only: send every fingerprint of the code instead of a sample"},
    {"--data-files", NULL, FLAG_SET, OFF(data_files), 0, NULL,
     "--code only: check a file that reads as data for secrets too"},
    {"--known-answers", NULL, FLAG_SET, OFF(known_answers), 0, NULL,
     "search pins whose advisory is known; exit 1 on a wrong answer, 2 when one could not be checked"},
    {"--json", NULL, FLAG_SET, OFF(json), 0, NULL, "the dependencies report as JSON"},
    {"--sarif", NULL, FLAG_SET, OFF(sarif), 0, NULL,
     "the dependencies report as a SARIF 2.1.0 log"},
    {"--ci", NULL, FLAG_SET, OFF(ci), 0, NULL,
     "--diff or --dependencies as a CI report: a workflow comment per finding, then a summary"},
    {"--whole", NULL, FLAG_STR, OFF(whole), 0, "<file|->",
     "--ci only: the same change as a diff carrying each manifest whole (git diff -U<large>)"},
    {"--fail-on", NULL, FLAG_STR, OFF(fail_on), 0, "<level>",
     "--ci only: the finding that exits 1: any (default), high, critical, exploited or never"},
    {"--scope", NULL, FLAG_STR, OFF(scope), 0, "<changed|all>",
     "--ci only: the pins a change adds (default), or every manifest of the repository"},
    {"--summary-file", NULL, FLAG_STR, OFF(summary_file), 0, "<path>",
     "--ci only: append the Markdown summary to this file"},
    {"--outputs-file", NULL, FLAG_STR, OFF(outputs_file), 0, "<path>",
     "--ci only: append affected=, exploited= and scan_findings= lines to this file"},
    {"--findings-file", NULL, FLAG_STR, OFF(findings_file), 0, "<path>",
     "--ci only: write the findings to this file as Markdown; removed when there are none"},
    {"--news", NULL, FLAG_STR, OFF(news), 0, "<file|->",
     "cyber security news about the names in this file, one a line"},
    {"--digest", NULL, FLAG_SET, OFF(digest), 0, NULL,
     "with --news or a manifest: only the news not shown before, one line a story"},
    {"--seen", NULL, FLAG_STR, OFF(seen), 0, "<file>",
     "--digest only: where the stories already shown are remembered"},
    {"--setup", NULL, FLAG_SET, OFF(setup), 0, NULL, "print this device's id, then exit"},
    {"--repair", NULL, FLAG_SET, OFF(repair), 0, NULL, "delete the cached index; it downloads again"},
    {"--verify-release", NULL, FLAG_STR, OFF(verify_release), 0, "<tarball>",
     "check a downloaded release against its .mldsa signature; the updater's own check"},
    {"--uninstall", NULL, FLAG_SET, OFF(uninstall), 0, NULL,
     "remove this install and its MCP entries"},
    {"--refresh-keys", NULL, FLAG_SET, OFF(refresh_keys), 0, NULL, "make new keys here, upload the public ones"},
    {"--offline", NULL, FLAG_SET, OFF(offline), 0, NULL, "send no request and do not update"},
    {"--check-search", NULL, FLAG_COUNT, OFF(check_search), 10, "[n]", "time n searches (default 10)"},
    {"--verify", NULL, FLAG_SET, OFF(verify), 0, NULL, "verify the key upload"},
    {"--compat", NULL, FLAG_SET, OFF(compat), 0, NULL, "print the client/server verdict, exit 0/1"},
    {"--usage", NULL, FLAG_SET, OFF(usage), 0, NULL, "print this account's allowance"},
    {"--signup", NULL, FLAG_STR, OFF(signup), 0, "<email>", "get an API key: mails a 6-digit code to this address"},
    {"--signup-code", NULL, FLAG_STR, OFF(signup_code), 0, "<code>", "finish --signup with the code; saves the key"},
};

#define FLAG_N (sizeof(FLAGS) / sizeof(FLAGS[0]))

static const FlagSpec *flag_for(const char *token) {
    for (size_t f = 0; f < FLAG_N; f++) {
        if (strcmp(token, FLAGS[f].name) == 0) return &FLAGS[f];
        if (FLAGS[f].alias && strcmp(token, FLAGS[f].alias) == 0) return &FLAGS[f];
    }
    return NULL;
}

static const SkytaleSearchArg SEARCH_ARGS[] = {
    {"dependencies",      "--dependencies", SKYTALE_ARG_FILE,   OFF(audit)},
    {"dependencies_file", "--dependencies", SKYTALE_ARG_PATH,   OFF(audit)},
    {"code",              "--code",         SKYTALE_ARG_FILE,   OFF(code)},
    {"code_file",         "--code",         SKYTALE_ARG_PATH,   OFF(code)},
    {"diff",              "--diff",         SKYTALE_ARG_FILE,   OFF(diff)},
    {"base",              "--base",         SKYTALE_ARG_FILE,   OFF(base)},
    {"filename",          "--filename",     SKYTALE_ARG_TEXT,   OFF(filename)},
    {"language",          "--language",     SKYTALE_ARG_TEXT,   OFF(language)},
    {"symbols",           "--symbols",      SKYTALE_ARG_TEXT,   OFF(symbols)},
    {"depth",             "--depth",        SKYTALE_ARG_NUMBER, OFF(depth)},
    {"thorough",          "--thorough",     SKYTALE_ARG_BOOL,   OFF(thorough)},
    {"data_files",        "--data-files",   SKYTALE_ARG_BOOL,   OFF(data_files)},
    {"format",            "--sarif",        SKYTALE_ARG_FORMAT, OFF(sarif)},
};

#define SEARCH_ARG_N (sizeof(SEARCH_ARGS) / sizeof(SEARCH_ARGS[0]))

const SkytaleSearchArg *skytale_cli_search_args(size_t *n) {
    *n = SEARCH_ARG_N;
    return SEARCH_ARGS;
}

const SkytaleSearchArg *skytale_cli_search_arg_find(const char *arg) {
    for (size_t i = 0; i < SEARCH_ARG_N; i++)
        if (strcmp(SEARCH_ARGS[i].arg, arg) == 0) return &SEARCH_ARGS[i];
    return NULL;
}

/* 1 when the next token is a positive number, not another flag. */
static int takes_number(int argc, char *argv[], int i) {
    return i + 1 < argc && parse_whole_number(argv[i + 1], strlen(argv[i + 1])) > 0;
}

/* The index of the last token the flag consumed, or -1 when a value flag
 * has nothing to take. */
static int apply_flag(const FlagSpec *spec, SkytaleCli *cli, int argc, char *argv[], int i) {
    switch (spec->kind) {
    case FLAG_SET:
        FLAG_AT(cli, spec, int) = 1;
        return i;
    case FLAG_STR:
        if (i + 1 >= argc) return -1;
        FLAG_AT(cli, spec, const char *) = argv[i + 1];
        return i + 1;
    case FLAG_NUM: {
        /* A non-number ("--depth all") is an error, not the default. */
        int n = i + 1 < argc ? parse_whole_number(argv[i + 1], strlen(argv[i + 1])) : -1;
        if (n < 0) return -1;
        FLAG_AT(cli, spec, int) = n;
        return i + 1;
    }
    default:
        if (!takes_number(argc, argv, i)) {
            FLAG_AT(cli, spec, int) = spec->bare;
            return i;
        }
        FLAG_AT(cli, spec, int) = parse_whole_number(argv[i + 1], strlen(argv[i + 1]));
        return i + 1;
    }
}

/* Bounds the help text's left-hand "name, alias <arg>" column. */
#define CLI_USAGE_LEFT_COL_CAP 48

void skytale_cli_usage(FILE *out) {
    const char *name = client_product_name(CLIENT_PRODUCT_SKYTALE);
    (void)fprintf(out, "usage: %s " SEARCH_VERB " <file|-> [options]\n"
                 "       %s " SEARCH_VERB " " NEWS_WORD " <name>... [--digest]\n"
                 "       %s [options]\n\n"
                 SEARCH_VERB " takes a manifest, lockfile or SBOM, a source file, or a unified\n"
                 "diff, and searches it for known vulnerabilities: a source file's imports,\n"
                 "copied code and dangerous calls, a diff's manifest files as dependencies and\n"
                 "its source files as code. Exit 1 on a finding, 2 when it could not complete.\n"
                 SEARCH_VERB " " NEWS_WORD " searches the cyber security news for the products,\n"
                 "packages or CVE ids named; a file called news is searched as ./news.\n"
                 "With no verb and no options the binary serves MCP over stdio.\n\n",
            name, name, name);
    for (size_t f = 0; f < FLAG_N; f++) {
        char left[CLI_USAGE_LEFT_COL_CAP];
        (void)snprintf(left, sizeof(left), "%s%s%s %s", FLAGS[f].name,
                 FLAGS[f].alias ? ", " : "", FLAGS[f].alias ? FLAGS[f].alias : "",
                 FLAGS[f].arg ? FLAGS[f].arg : "");
        (void)fprintf(out, "  %-34s %s\n", left, FLAGS[f].help);
    }
}

int skytale_cli_early_exit(const SkytaleCli *cli, const char *version) {
    /* An unrecognised flag warns; it does not refuse. */
    if (cli->unknown_flag)
        (void)fprintf(stderr, "%s: unknown option %s (try --help)\n",
                client_product_name(CLIENT_PRODUCT_SKYTALE), cli->unknown_flag);
    if (cli->help) {
        skytale_cli_usage(stdout);
        return 1;
    }
    if (cli->version) {
        printf("%s %s (protocol %d.%d, floor %d)\n", client_product_name(CLIENT_PRODUCT_SKYTALE),
               version, SKYTALE_PROTOCOL_FMT_MAJOR, SKYTALE_PROTOCOL_FMT_MINOR,
               SKYTALE_PROTOCOL_FMT_FLOOR);
        return 1;
    }
    return 0;
}

/* 1 when `word` is `search news` or one of its names, taken here. */
static int take_news_word(SkytaleCli *cli, const char *word) {
    if (word[0] == '-' && word[1] != '\0') return 0;
    if (!cli->news_verb) {
        if (!cli->search || cli->file || strcmp(word, NEWS_WORD) != 0) return 0;
        cli->news_verb = 1;
    } else if (cli->news_name_n < SKYTALE_CLI_NEWS_NAMES_MAX) {
        cli->news_names[cli->news_name_n++] = word;
    } else {
        cli->news_name_over = 1;
    }
    return 1;
}

/* A token that is no flag: the verb when it comes first, an unknown option
 * when it is flag-shaped ("-" is stdin, not a flag), else the file `search`
 * names. Without the verb a bare word is ignored. */
static void take_word(SkytaleCli *cli, const char *word, int first) {
    if (take_news_word(cli, word)) return;
    if (first && strcmp(word, SEARCH_VERB) == 0) {
        cli->search = 1;
    } else if (word[0] == '-' && word[1] != '\0') {
        if (!cli->unknown_flag) cli->unknown_flag = word;
    } else if (cli->search && !cli->file) {
        cli->file = word;
    } else if (cli->search) {
        cli->extra_file = word;
    }
}

void skytale_cli_parse(int argc, char *argv[], SkytaleCli *cli) {
    memset(cli, 0, sizeof(*cli));
    /* -1 is absent; 0 means the file's own pins only. */
    cli->depth = -1;
    /* --version and --help win wherever they appear, even as a flag's value. */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--version") == 0) cli->version = 1;
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) cli->help = 1;
    }
    for (int i = 1; i < argc; i++) {
        const FlagSpec *spec = flag_for(argv[i]);
        if (!spec) {
            take_word(cli, argv[i], i == 1);
            continue;
        }
        int last = apply_flag(spec, cli, argc, argv, i);
        if (last < 0) {
            cli->missing_value = spec->name;
            continue;
        }
        i = last;
    }
}

/* In precedence order: the first row whose field is set names the mode. */
typedef struct {
    SkytaleMode mode;
    size_t offset;
    int pointer;     /* 1 when the field is a const char *, 0 for an int */
} ModeSpec;

static const ModeSpec MODES[] = {
    {SKYTALE_MODE_SETUP,        OFF(setup),              0},
    {SKYTALE_MODE_UNINSTALL,    OFF(uninstall),          0},
    {SKYTALE_MODE_REPAIR,       OFF(repair),             0},
    {SKYTALE_MODE_REFRESH_KEYS, OFF(refresh_keys),       0},
    {SKYTALE_MODE_COMPAT,       OFF(compat),             0},
    {SKYTALE_MODE_VERIFY,       OFF(verify),             0},
    {SKYTALE_MODE_USAGE,        OFF(usage),              0},
    {SKYTALE_MODE_SIGNUP,       OFF(signup),             1},
    {SKYTALE_MODE_SIGNUP_CODE,  OFF(signup_code),        1},
    {SKYTALE_MODE_CHECK_SEARCH,    OFF(check_search),          0},
    /* One mode; the planner decides from the arguments what is searched. */
    {SKYTALE_MODE_AUDIT,        OFF(search),             0},
    {SKYTALE_MODE_AUDIT,        OFF(audit),              1},
    {SKYTALE_MODE_AUDIT,        OFF(code),               1},
    {SKYTALE_MODE_AUDIT,        OFF(diff),               1},
    {SKYTALE_MODE_AUDIT,        OFF(files_from),         1},
    {SKYTALE_MODE_AUDIT,        OFF(news),               1},
    {SKYTALE_MODE_AUDIT,        OFF(digest),             0},
    {SKYTALE_MODE_KNOWN_ANSWERS, OFF(known_answers),     0},
};

SkytaleMode skytale_cli_mode(const SkytaleCli *cli) {
    for (size_t m = 0; m < sizeof(MODES) / sizeof(MODES[0]); m++) {
        const void *field = (const char *)cli + MODES[m].offset;
        int selected = MODES[m].pointer ? *(const char *const *)field != NULL
                                        : *(const int *)field > 0;
        if (selected) return MODES[m].mode;
    }
    return SKYTALE_MODE_MCP;
}

static const char *arg_path(const SkytaleCli *cli, const SkytaleSearchArg *a) {
    return *(const char *const *)((const char *)cli + a->offset);
}

/* How many file-valued flags read stdin; at most one may. */
static int stdin_flags(const SkytaleCli *cli) {
    int n = 0;
    for (size_t i = 0; i < SEARCH_ARG_N; i++) {
        const char *path = SEARCH_ARGS[i].kind == SKYTALE_ARG_FILE ? arg_path(cli, &SEARCH_ARGS[i])
                                                               : NULL;
        if (path && strcmp(path, "-") == 0) n++;
    }
    if (cli->whole && strcmp(cli->whole, "-") == 0) n++;
    if (cli->file && strcmp(cli->file, "-") == 0) n++;
    if (cli->files_from && strcmp(cli->files_from, "-") == 0) n++;
    return n;
}

/* `search news`: some names, not too many, and no names file beside them. */
static int news_words_ok(const SkytaleCli *cli, char *err, size_t err_len) {
    const char *why = !cli->news_name_n ? "name what to search: " SEARCH_VERB " " NEWS_WORD
                                          " <product|package|CVE id>..."
                      : cli->news_name_over ? "too many names; list them in a file for --news"
                      : cli->news ? SEARCH_VERB " " NEWS_WORD " takes names or --news a file, not both"
                      : NULL;
    if (why) (void)snprintf(err, err_len, "%s", why);
    return why == NULL;
}

/* The verb's own rules: one unflagged file at most, and something to search. */
static int search_words_ok(const SkytaleCli *cli, char *err, size_t err_len) {
    if (cli->news_verb) return news_words_ok(cli, err, err_len);
    if (cli->extra_file) {
        (void)snprintf(err, err_len, "search takes one file; name %s with --dependencies, "
                 "--code or --diff, or list several with --files-from", cli->extra_file);
        return 0;
    }
    if (cli->search && !cli->file && !cli->audit && !cli->code && !cli->diff && !cli->files_from) {
        (void)snprintf(err, err_len, "name what to search: " SEARCH_VERB " <manifest|lockfile|"
                 "SBOM|source file|diff>; - reads stdin");
        return 0;
    }
    return 1;
}

/* A list is searched file by file as `search <file>` is, each report as
 * text: one document cannot hold several reports. */
static int files_from_ok(const SkytaleCli *cli, char *err, size_t err_len) {
    if (!cli->files_from) return 1;
    const struct { int set; const char *name; } refused[] = {
        {cli->file != NULL, "a searched file"}, {cli->audit != NULL, "--dependencies"},
        {cli->code != NULL, "--code"},          {cli->diff != NULL, "--diff"},
        {cli->base != NULL, "--base"},          {cli->filename != NULL, "--filename"},
        {cli->json, "--json"},                  {cli->sarif, "--sarif"},
        {cli->ci, "--ci"},
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        if (!refused[i].set) continue;
        (void)snprintf(err, err_len, "--files-from cannot be combined with %s", refused[i].name);
        return 0;
    }
    return 1;
}

int skytale_cli_each_listed(Strbuf *list, SkytaleCliPathVisit visit, void *ctx) {
    if (!list->len) return 0;
    int n = 0;
    char *rest = NULL;
    for (char *line = strtok_r(sb_cstr(list), "\n", &rest); line; line = strtok_r(NULL, "\n", &rest)) {
        size_t len = strlen(line);
        /* strtok_r never yields an empty line. */
        if (line[len - 1] == '\r') line[--len] = '\0';
        if (!len) continue;
        visit(line, ctx);
        n++;
    }
    return n;
}

int skytale_cli_worst_exit(int so_far, int next) {
    if (so_far == 1 || next == 1) return 1;
    return so_far ? so_far : next;
}

int skytale_cli_validate(SkytaleCli *cli, char *err, size_t err_len) {
    if (cli->missing_value) {
        (void)snprintf(err, err_len, "%s needs a value", cli->missing_value);
        return -1;
    }
    if (stdin_flags(cli) > 1) {
        (void)snprintf(err, err_len, "only one of the searched file, --dependencies, --code, "
                 "--diff, --base, --whole and --files-from can read stdin");
        return -1;
    }
    if (!search_words_ok(cli, err, err_len) || !files_from_ok(cli, err, err_len)) return -1;
    return 0;
}

static int arg_int(const SkytaleCli *cli, const SkytaleSearchArg *a) {
    return *(const int *)((const char *)cli + a->offset);
}

/* `,"name":`; every argument follows an earlier one. */
static void member(Strbuf *req, const char *name) {
    sb_adds(req, ",\"");
    sb_adds(req, name);
    sb_adds(req, "\":");
}

/* The contents of `path` under `name`; an absent path emits nothing. 0 with
 * `bad` naming an unreadable one. */
static int emit_file(Strbuf *req, const char *name, const char *path,
                     SkytaleCliFileRead read_file, const char **bad) {
    if (!path) return 1;
    Strbuf text;
    sb_init(&text);
    int ok = read_file(path, &text);
    if (ok) {
        member(req, name);
        json_emit_str(req, text.buf ? text.buf : "", text.len);
    } else {
        *bad = path;
    }
    sb_free(&text);
    return ok;
}

/* Each file-valued flag's contents, then the unflagged file's under `file`. */
static int emit_file_args(Strbuf *req, const SkytaleCli *cli, SkytaleCliFileRead read_file,
                          const char **bad) {
    for (size_t i = 0; i < SEARCH_ARG_N; i++) {
        const SkytaleSearchArg *a = &SEARCH_ARGS[i];
        if (a->kind != SKYTALE_ARG_FILE) continue;
        if (!emit_file(req, a->arg, arg_path(cli, a), read_file, bad)) return 0;
    }
    return emit_file(req, "file", cli->file, read_file, bad);
}

static void emit_value_args(Strbuf *req, const SkytaleCli *cli) {
    for (size_t i = 0; i < SEARCH_ARG_N; i++) {
        const SkytaleSearchArg *a = &SEARCH_ARGS[i];
        if (a->kind == SKYTALE_ARG_TEXT && arg_path(cli, a)) {
            member(req, a->arg);
            json_emit_cstr(req, arg_path(cli, a));
        } else if (a->kind == SKYTALE_ARG_NUMBER && arg_int(cli, a) >= 0) {
            member(req, a->arg);
            json_emit_int(req, arg_int(cli, a));
        } else if (a->kind == SKYTALE_ARG_BOOL && arg_int(cli, a)) {
            member(req, a->arg);
            sb_adds(req, "true");
        }
    }
}

/* The default --filename: the searched file's basename ("" for stdin),
 * preferring --code since the language is read from it. */
static const char *searched_file_name(const SkytaleCli *cli) {
    const char *path = cli->code ? cli->code : cli->file ? cli->file : cli->audit;
    if (!path || strcmp(path, "-") == 0) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* CI-only arguments: the whole-file diff's contents and the two options
 * verbatim (the planner validates them). */
static int emit_ci_args(Strbuf *req, const SkytaleCli *cli, SkytaleCliFileRead read_file,
                        const char **bad) {
    const struct { const char *arg, *value; } words[] = {{"fail_on", cli->fail_on},
                                                         {"scope", cli->scope}};
    for (size_t i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
        if (!words[i].value) continue;
        member(req, words[i].arg);
        json_emit_cstr(req, words[i].value);
    }
    return emit_file(req, "whole", cli->whole, read_file, bad);
}

static const char *format_word(const SkytaleCli *cli) {
    if (cli->digest) return "\"digest\"";
    return cli->ci ? "\"ci\"" : cli->sarif ? "\"sarif\"" : cli->json ? "\"json\"" : "\"text\"";
}

/* The digest's memory under `seen`; a file not written yet is an empty one. */
static void emit_seen(Strbuf *req, const SkytaleCli *cli, SkytaleCliFileRead read_file) {
    if (!cli->seen) return;
    Strbuf text;
    sb_init(&text);
    (void)read_file(cli->seen, &text);
    member(req, "seen");
    json_emit_str(req, sb_cstr(&text), text.len);
    sb_free(&text);
}

/* The names as a --news file holds them, one a line. */
static void emit_news_names(Strbuf *req, const SkytaleCli *cli) {
    Strbuf names;
    sb_init(&names);
    for (int i = 0; i < cli->news_name_n; i++) {
        sb_adds(&names, cli->news_names[i]);
        sb_adds(&names, "\n");
    }
    member(req, "news");
    json_emit_str(req, sb_cstr(&names), names.len);
    sb_free(&names);
}

int skytale_cli_news(const SkytaleCli *cli) {
    return cli->news != NULL || cli->news_verb;
}

int skytale_cli_query_request(Strbuf *req, const SkytaleCli *cli, SkytaleCliFileRead read_file,
                           const char **bad) {
    SkytaleCli named = *cli;
    if (!named.filename) named.filename = searched_file_name(cli);
    sb_adds(req, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"planner/audit_cli\",\"params\":"
                 "{\"name\":\"search\",\"arguments\":{\"format\":");
    sb_adds(req, format_word(cli));
    if (!emit_file_args(req, &named, read_file, bad)) return 0;
    /* Not a `search` tool argument, so not in SEARCH_ARGS: only a news search sends it. */
    if (cli->news_verb) emit_news_names(req, cli);
    else if (!emit_file(req, "news", cli->news, read_file, bad)) return 0;
    emit_seen(req, cli, read_file);
    emit_value_args(req, &named);
    if (cli->ci && !emit_ci_args(req, cli, read_file, bad)) return 0;
    sb_adds(req, "}}}");
    return 1;
}

/* 0 when the member is not a string; "" counts as one. */
int skytale_cli_answer_text(JsonStr doc, const char *name, char **text) {
    JsonStr raw;
    if (!json_walk_find(doc, name, &raw) || raw.len < 2 || raw.ptr[0] != '"') return 0;
    *text = json_str_dup((JsonStr){raw.ptr + 1, raw.len - 2});
    return 1;
}

int skytale_cli_print_answer(FILE *out, FILE *err, JsonStr doc) {
    JsonStr code;
    int64_t n = 1;
    char *report = NULL, *aside = NULL;
    if (!json_walk_find(doc, "exit_code", &code) ||
        !json_parse_int(code.ptr, code.ptr + code.len, &n) ||
        !skytale_cli_answer_text(doc, "report", &report))
        return -1;
    if (report[0]) (void)fprintf(out, "%s\n", report);
    free(report);
    if (skytale_cli_answer_text(doc, "aside", &aside) && aside[0]) (void)fprintf(err, "%s\n", aside);
    free(aside);
    return (int)n;
}
