#include "client_config.h"
#include "private_io.h"

#include "str_append.h"
#include "xalloc.h"

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* The file is read whole; anything longer is not a config file. */
#define CONFIG_TEXT_CAP 4096

/* "<skytale_home>/config", the only path this module builds. */
#define CONFIG_PATH_CAP 600
/* Written beside the config, then renamed over it. */
#define CONFIG_TMP_SUFFIX ".new"

/* `line` past "<key>=" when it carries that key, else NULL. */
static const char *value_for(const char *line, const char *key) {
    size_t n = strlen(key);
    return strncmp(line, key, n) == 0 ? line + n : NULL;
}

/* Copies the value when `line` carries this key; returns whether it did. */
static int take(const char *line, const char *key, const char **dest) {
    const char *value = value_for(line, key);
    if (!value) return 0;
    *dest = xstrdup(value);
    return 1;
}

static void apply_line(const char *line, ClientConfig *out) {
    if (take(line, "api_key=", &out->api_key)) return;
    (void)take(line, "auto_update=", &out->auto_update);
}

/* The file's bytes, NUL-terminated; 0 when absent or empty. */
static size_t read_whole(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t got = read(fd, out, cap - 1);
    close(fd);
    if (got <= 0) return 0;
    out[got] = '\0';
    return (size_t)got;
}

static void config_path(const char *skytale_home, char path[CONFIG_PATH_CAP]) {
    size_t at = str_append(path, CONFIG_PATH_CAP, 0, skytale_home);
    str_append(path, CONFIG_PATH_CAP, at, "/config");
}

void client_config_load(const char *skytale_home, ClientConfig *out) {
    memset(out, 0, sizeof(*out));
    char path[CONFIG_PATH_CAP];
    config_path(skytale_home, path);

    char text[CONFIG_TEXT_CAP];
    if (read_whole(path, text, sizeof(text)) == 0) return;
    char *line = text;
    while (*line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        apply_line(line, out);
        if (!nl) return;
        line = nl + 1;
    }
}

const char *client_config_api_key(const ClientConfig *cfg, const char *env_key) {
    if (env_key && env_key[0]) return env_key;
    return cfg->api_key ? cfg->api_key : "";
}

/* Every line of `text` but an api_key= one, then the new key's. */
static size_t replaced_key(char *text, const char *api_key, char *out, size_t cap) {
    size_t at = 0;
    for (char *line = text; *line;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (*line && !value_for(line, "api_key=")) {
            at = str_append(out, cap, at, line);
            at = str_append(out, cap, at, "\n");
        }
        if (!nl) break;
        line = nl + 1;
    }
    at = str_append(out, cap, at, "api_key=");
    at = str_append(out, cap, at, api_key);
    return str_append(out, cap, at, "\n");
}

int client_config_save_api_key(const char *skytale_home, const char *api_key) {
    char path[CONFIG_PATH_CAP], tmp[CONFIG_PATH_CAP + sizeof(CONFIG_TMP_SUFFIX)];
    config_path(skytale_home, path);
    (void)snprintf(tmp, sizeof(tmp), "%s%s", path, CONFIG_TMP_SUFFIX);
    char text[CONFIG_TEXT_CAP] = {0}, next[CONFIG_TEXT_CAP];
    (void)read_whole(path, text, sizeof(text));
    size_t len = replaced_key(text, api_key, next, sizeof(next));
    (void)mkdir(skytale_home, S_IRWXU);
    if (write_private_file(tmp, next, len) != 0 || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}
