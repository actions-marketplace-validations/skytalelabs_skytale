/* `--uninstall`: drop this product's MCP entry from every host config the
 * installer writes (OpenClaw's through its own CLI), the skill copies, then
 * the install directory the running binary resolved. The config edits are
 * in-place text transforms; this module reads no environment beyond the PATH
 * that finds OpenClaw's CLI, holds no state and has no network symbols. */
#ifndef SKYTALE_UNINSTALL_H
#define SKYTALE_UNINSTALL_H

#include <stddef.h>
#include <stdio.h>

#include "client_process_env.h"

/* What one uninstall acts on. Every member is handed in by the caller. */
typedef struct {
    const char *product;       /* the MCP server name the installer wrote */
    const char *skytale_home;  /* the install directory to delete */
    const char *home;          /* $HOME: the host configs hang off it */
    const char *config_home;   /* $XDG_CONFIG_HOME; NULL or empty -> $HOME/.config */
} UninstallTarget;

/* How one config file states its servers, hence which editor it takes. */
typedef enum {
    UNINSTALL_CONFIG_JSON = 0,  /* Claude Code, Cursor, Claude Desktop */
    UNINSTALL_CONFIG_TOML,      /* Codex CLI */
} UninstallConfigKind;

#define UNINSTALL_PATH_MAX 600

/* A host config is a few kilobytes of server entries. A file past this is
 * not one, and is left exactly as it was found. */
#define UNINSTALL_FILE_MAX (4ul * 1024ul * 1024ul)

/* How many config files an uninstall may touch: four JSON hosts (Claude
 * Code, Cursor, and Claude Desktop's macOS and XDG locations) plus Codex. */
#define UNINSTALL_CONFIG_MAX 5

typedef struct {
    char path[UNINSTALL_PATH_MAX];
    UninstallConfigKind kind;
} UninstallConfig;

/* Every config file the installer writes, in edit order; at most `cap`. */
size_t uninstall_config_paths(const UninstallTarget *t, UninstallConfig *out,
                              size_t cap);

/* Remove `name` from the "mcpServers" object of the JSON in `text`, in place,
 * leaving every other byte as it was. Returns the new length; `len` with
 * *changed 0 when no such server is named or the document is malformed. */
size_t uninstall_json_drop_server(char *text, size_t len, const char *name,
                                  int *changed);

/* The same for Codex's TOML: drop the `[mcp_servers.<name>]` table and its
 * key lines, up to the next table header, leaving the rest of the file
 * (other servers, user settings, comments) as it was. */
size_t uninstall_toml_drop_table(char *text, size_t len, const char *name,
                                 int *changed);

/* One config file: drop this product's entry, writing back only on change.
 * 1 when rewritten, 0 when there was nothing to do, -1 when the rewrite failed. */
int uninstall_edit_config(const UninstallConfig *c, const char *product);

/* `rm -rf path`, depth first, following no symlink. Returns 0 when the path
 * is gone. */
int uninstall_remove_tree(const char *path);

/* Drop `product` from OpenClaw's servers through its own CLI, which owns
 * that config. 1 when dropped, 0 when no CLI is on the PATH, -1 when it failed. */
int uninstall_unset_openclaw(const char *product);

/* The actions a run takes, injected by the caller. */
typedef struct {
    int (*edit_config)(const UninstallConfig *c, const char *product);
    int (*remove_tree)(const char *path);
    int (*unset_openclaw)(const char *product);
} UninstallOps;

/* The three above, bound to this module's own. */
extern const UninstallOps UNINSTALL_REAL_OPS;

/* The whole mode: every config file, OpenClaw, the hosts' skill copies, then the
 * install directory, one line per thing removed on `out`. Returns the exit status. */
int uninstall_run(const UninstallTarget *t, const UninstallOps *ops, FILE *out);

/* uninstall_run over the product, the resolved home and the process environment.
 * `skytale_home` is the directory removed; call it before any config, key or index work. */
int uninstall_from_env(const char *product, const char *skytale_home,
                       const ClientProcessEnv *env, FILE *out);

#endif /* SKYTALE_UNINSTALL_H */
