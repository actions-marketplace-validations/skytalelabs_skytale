#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700   /* nftw(); glibc declares it only under X/Open */
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "uninstall.h"

#include <fcntl.h>
#include <ftw.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "atomic_io.h"
#include "json_scan.h"
#include "json_walk.h"

extern char **environ;

/* Where each host keeps the skill the installer copies, under $HOME. */
static const char *const SKILL_DIRS[] = {".claude/skills", ".codex/skills", ".openclaw/skills"};

/* nftw() descriptors held open at once: the install tree is shallow. */
static const int REMOVE_TREE_FDS = 8;

/* The caller's array as it fills: one place holds how far it has got and
 * how far it may go, so a short array truncates instead of overrunning. */
typedef struct {
    UninstallConfig *out;
    size_t n;
    size_t cap;
} ConfigSink;

static void add_config(ConfigSink *s, UninstallConfigKind kind,
                       const char *dir, const char *tail) {
    if (s->n >= s->cap) return;
    (void)snprintf(s->out[s->n].path, sizeof(s->out[s->n].path), "%s/%s", dir, tail);
    s->out[s->n].kind = kind;
    s->n++;
}

size_t uninstall_config_paths(const UninstallTarget *t, UninstallConfig *out,
                              size_t cap) {
    const char *home = t->home ? t->home : "";
    ConfigSink sink = {out, 0, cap};
    add_config(&sink, UNINSTALL_CONFIG_JSON, home, ".claude.json");
    add_config(&sink, UNINSTALL_CONFIG_JSON, home, ".cursor/mcp.json");
    /* Claude Desktop's config path differs per platform and honours
     * XDG_CONFIG_HOME. Both are visited; an absent one is skipped. */
    add_config(&sink, UNINSTALL_CONFIG_JSON, home,
               "Library/Application Support/Claude/claude_desktop_config.json");
    char config_home[UNINSTALL_PATH_MAX];
    if (t->config_home && t->config_home[0])
        (void)snprintf(config_home, sizeof(config_home), "%s", t->config_home);
    else
        (void)snprintf(config_home, sizeof(config_home), "%s/.config", home);
    add_config(&sink, UNINSTALL_CONFIG_JSON, config_home,
               "Claude/claude_desktop_config.json");
    add_config(&sink, UNINSTALL_CONFIG_TOML, home, ".codex/config.toml");
    return sink.n;
}

/* One member of a JSON object as the bytes it occupies, with the commas either
 * side: the cut takes one separator with it so the document still parses. */
typedef struct {
    const char *content;     /* just past the object's opening brace */
    const char *end;         /* just past the value */
    const char *comma;       /* the comma after the value, or NULL */
    const char *prev_comma;  /* the comma before the member, or NULL */
} JsonMember;

/* The member named `name` inside the object `obj`. 0 when the object does
 * not name it, which a malformed or truncated object reads as too. */
static int find_member(JsonStr obj, const char *name, JsonMember *m) {
    const char *end = obj.ptr + obj.len;
    /* json_walk_find measured `obj` off a value: non-empty, no leading whitespace. */
    if (*obj.ptr != '{') return 0;
    const char *p = obj.ptr + 1;
    m->content = p;
    m->prev_comma = NULL;
    for (;;) {
        json_skip_ws(&p, end);
        if (p >= end || *p != '"') return 0;   /* the closing brace, or junk */
        JsonStr key;
        const char *after_key = json_member_key(p, end, &key);
        if (!after_key) return 0;
        const char *value_end = json_skip_value(after_key, end);
        if (!value_end) return 0;
        const char *next = value_end;
        json_skip_ws(&next, end);
        const char *comma = (next < end && *next == ',') ? next : NULL;
        if (json_str_eq(key, name)) {
            m->end = value_end;
            m->comma = comma;
            return 1;
        }
        if (!comma) return 0;
        m->prev_comma = comma;
        p = comma + 1;
    }
}

size_t uninstall_json_drop_server(char *text, size_t len, const char *name,
                                  int *changed) {
    *changed = 0;
    const JsonStr doc = {text, len};
    JsonStr servers;
    if (!json_walk_find(doc, "mcpServers", &servers)) return len;
    JsonMember m;
    if (!find_member(servers, name, &m)) return len;
    /* Cut from just past the separator before the member, so the
     * indentation that introduced it goes with it. */
    const char *from = m.prev_comma ? m.prev_comma + 1 : m.content;
    const char *to = m.end;
    if (m.comma) to = m.comma + 1;                   /* a sibling follows */
    else if (m.prev_comma) from = m.prev_comma;      /* the last of several */
    const size_t head = (size_t)(from - text);
    const size_t tail = (size_t)(text + len - to);
    memmove(text + head, to, tail);
    *changed = 1;
    return head + tail;
}

static int toml_blank(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

/* The offset of the line's first byte that is not indentation. */
static size_t toml_indent_end(const char *line, size_t len) {
    size_t i = 0;
    while (i < len && toml_blank(line[i])) i++;
    return i;
}

/* Just past the line's last byte of content: a comment, and the blanks
 * before it, are no part of the header. */
static size_t toml_content_end(const char *line, size_t len, size_t from) {
    size_t stop = from;
    while (stop < len && line[stop] != '#') stop++;
    /* line[from] is the '[' the caller matched, so the walk back over the
     * blanks stops there and cannot run off the start of the line. */
    while (toml_blank(line[stop - 1])) stop--;
    return stop;
}

/* Just past the bracket(s) closing a header that opens at `from`, or 0 when
 * the span holds no name between brackets. */
static size_t toml_brackets_end(const char *line, size_t from, size_t stop) {
    size_t k = from + 1;
    if (k < stop && line[k] == '[') k++;
    const size_t name_start = k;
    while (k < stop && line[k] != '[' && line[k] != ']') k++;
    if (k == name_start || k >= stop) return 0;
    k++;                                   /* the closing bracket */
    if (k < stop && line[k] == ']') k++;
    return k;
}

/* The normalised text of a TOML table header line ("[mcp_servers.x]"), or 0:
 * '[' or '[[', a bracket-free name, the closing bracket(s), then only a comment. */
static int toml_header(const char *line, size_t len, char *out, size_t cap) {
    const size_t i = toml_indent_end(line, len);
    if (i >= len || line[i] != '[') return 0;
    const size_t stop = toml_content_end(line, len, i);
    if (toml_brackets_end(line, i, stop) != stop) return 0;
    (void)snprintf(out, cap, "%.*s", (int)(stop - i), line + i);
    return 1;
}

/* The file's trailing blank lines, dropped, with exactly one newline left:
 * removing the last table otherwise leaves the blank line that separated it
 * from its neighbour. */
static size_t trim_trailing_blanks(char *text, size_t len) {
    while (len > 0 && (text[len - 1] == '\n' || text[len - 1] == '\r' ||
                       text[len - 1] == ' ' || text[len - 1] == '\t'))
        len--;
    if (len > 0) text[len++] = '\n';
    return len;
}

size_t uninstall_toml_drop_table(char *text, size_t len, const char *name,
                                 int *changed) {
    char table[UNINSTALL_PATH_MAX];
    (void)snprintf(table, sizeof(table), "[mcp_servers.%s]", name);
    *changed = 0;
    size_t out = 0, i = 0;
    int dropping = 0;
    while (i < len) {
        size_t eol = i;
        while (eol < len && text[eol] != '\n') eol++;
        const size_t next = eol < len ? eol + 1 : len;
        char header[UNINSTALL_PATH_MAX];
        if (toml_header(text + i, eol - i, header, sizeof(header)))
            dropping = strcmp(header, table) == 0;
        if (dropping) {
            *changed = 1;
        } else {
            memmove(text + out, text + i, next - i);
            out += next - i;
        }
        i = next;
    }
    return *changed ? trim_trailing_blanks(text, out) : len;
}

/* The whole file at `path`, or NULL. A stream with no size reports -1, which
 * the unsigned comparison refuses as too large. */
static char *read_whole(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    (void)fseek(f, 0, SEEK_END);
    const unsigned long size = (unsigned long)ftell(f);
    rewind(f);
    char *buf = size <= UNINSTALL_FILE_MAX ? malloc((size_t)size + 1) : NULL;
    if (buf) {
        *len = fread(buf, 1, (size_t)size, f);
        buf[*len] = '\0';
    }
    (void)fclose(f);
    return buf;
}

int uninstall_edit_config(const UninstallConfig *c, const char *product) {
    size_t len = 0;
    char *text = read_whole(c->path, &len);
    if (!text) return 0;
    int changed = 0;
    const size_t kept = c->kind == UNINSTALL_CONFIG_TOML
        ? uninstall_toml_drop_table(text, len, product, &changed)
        : uninstall_json_drop_server(text, len, product, &changed);
    int rc = 0;
    if (changed) rc = atomic_write(c->path, text, kept) == 0 ? 1 : -1;
    free(text);
    return rc;
}

static int remove_entry(const char *path, const struct stat *st, int type,
                        struct FTW *ftw) {
    (void)st; (void)type; (void)ftw;
    return remove(path);
}

int uninstall_remove_tree(const char *path) {
    struct stat st;
    /* macOS nftw refuses a root that is not a directory (ENOTDIR). */
    if (lstat(path, &st) == 0 && !S_ISDIR(st.st_mode)) return remove(path);
    /* FTW_DEPTH gives the children before the directory holding them, so a
     * single remove() per entry empties the tree; FTW_PHYS keeps a symlink
     * in the install directory from leading the walk out of it. */
    return nftw(path, remove_entry, REMOVE_TREE_FDS, FTW_DEPTH | FTW_PHYS);
}

/* `openclaw mcp <verb> <product>`, silenced: its exit status, or -1 when
 * there is no CLI to run. */
static int run_openclaw(const char *verb, const char *product) {
    posix_spawn_file_actions_t quiet;
    posix_spawn_file_actions_init(&quiet);
    (void)posix_spawn_file_actions_addopen(&quiet, 0, "/dev/null", O_RDONLY, 0);
    (void)posix_spawn_file_actions_addopen(&quiet, 1, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_adddup2(&quiet, 1, 2);
    char *const argv[] = {"openclaw", "mcp", (char *)verb, (char *)product, NULL};
    pid_t pid = -1;
    const int rc = posix_spawnp(&pid, "openclaw", &quiet, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&quiet);
    if (rc != 0) return -1;
    int status = 0;
    (void)waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* `unset` exits 1 for an entry that is not there, so `show` asks first. */
int uninstall_unset_openclaw(const char *product) {
    if (run_openclaw("show", product) != 0) return 0;
    return run_openclaw("unset", product) == 0 ? 1 : -1;
}

const UninstallOps UNINSTALL_REAL_OPS = {uninstall_edit_config, uninstall_remove_tree,
                                         uninstall_unset_openclaw};

/* Every host config, with one line per file actually rewritten. Non-zero
 * when one of them could not be. */
static int clean_configs(const UninstallTarget *t, const UninstallOps *ops, FILE *out) {
    UninstallConfig configs[UNINSTALL_CONFIG_MAX];
    const size_t n = uninstall_config_paths(t, configs, UNINSTALL_CONFIG_MAX);
    int failed = 0;
    for (size_t i = 0; i < n; i++) {
        const int rc = ops->edit_config(&configs[i], t->product);
        if (rc > 0)
            (void)fprintf(out, "Removed the %s entry from %s\n", t->product,
                          configs[i].path);
        if (rc < 0) {
            (void)fprintf(out, "Could not rewrite %s\n", configs[i].path);
            failed = 1;
        }
    }
    return failed;
}

/* OpenClaw's config is JSON5 its running service rewrites, so its CLI drops the entry. */
static int clean_openclaw(const UninstallTarget *t, const UninstallOps *ops, FILE *out) {
    const int rc = ops->unset_openclaw(t->product);
    if (rc > 0) (void)fprintf(out, "Removed the %s entry from OpenClaw\n", t->product);
    if (rc < 0)
        (void)fprintf(out, "Could not remove the %s entry from OpenClaw: run "
                           "openclaw mcp unset %s\n", t->product, t->product);
    return rc < 0;
}

/* The skill each host was given a copy of; an absent one is skipped. */
static int remove_skills(const UninstallTarget *t, const UninstallOps *ops, FILE *out) {
    int failed = 0;
    for (size_t i = 0; i < sizeof(SKILL_DIRS) / sizeof(SKILL_DIRS[0]); i++) {
        char path[UNINSTALL_PATH_MAX];
        struct stat st;
        (void)snprintf(path, sizeof(path), "%s/%s/%s", t->home ? t->home : "",
                       SKILL_DIRS[i], t->product);
        if (lstat(path, &st) != 0) continue;
        const int rc = ops->remove_tree(path);
        (void)fprintf(out, rc == 0 ? "Removed %s\n" : "Could not remove %s\n", path);
        failed |= rc != 0;
    }
    return failed;
}

/* The install directory this binary runs from. */
static int remove_home(const UninstallTarget *t, const UninstallOps *ops, FILE *out) {
    const char *home = t->skytale_home;
    struct stat st;
    if (!home || !home[0] || lstat(home, &st) != 0) {
        (void)fprintf(out, "No install directory at %s -- nothing to remove.\n",
                      home ? home : "");
        return 0;
    }
    if (ops->remove_tree(home) != 0) {
        (void)fprintf(out, "Could not remove %s\n", home);
        return 1;
    }
    (void)fprintf(out, "Removed %s\n", home);
    return 0;
}

int uninstall_run(const UninstallTarget *t, const UninstallOps *ops, FILE *out) {
    int failed = clean_configs(t, ops, out);
    failed |= clean_openclaw(t, ops, out);
    failed |= remove_skills(t, ops, out);
    failed |= remove_home(t, ops, out);
    (void)fprintf(out, "%s uninstalled. Your API key is still valid if you "
                       "reinstall.\n", t->product);
    (void)fflush(out);
    return failed ? 1 : 0;
}

int uninstall_from_env(const char *product, const char *skytale_home,
                       const ClientProcessEnv *env, FILE *out) {
    const UninstallTarget target = {product, skytale_home, env->home,
                                    env->config_home};
    return uninstall_run(&target, &UNINSTALL_REAL_OPS, out);
}
