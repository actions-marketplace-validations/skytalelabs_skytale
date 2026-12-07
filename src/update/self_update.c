#include "self_update.h"

#include "str_append.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

/* "<exe_dir>/VERSION", the only path this module builds. */
#define SELF_UPDATE_PATH_CAP 600

void self_update_platform(char *out, size_t out_len) {
    const char *arch =
#if defined(__aarch64__) || defined(__arm64__)
        "arm64";
#else
        "x86_64";
#endif
    const char *os_name =
#if defined(__APPLE__)
        "darwin";
#else
        "linux";
#endif
    size_t at = str_append(out, out_len, 0, os_name);
    at = str_append(out, out_len, at, "-");
    str_append(out, out_len, at, arch);
}

void self_update_installed(const char *exe_dir, char *out, size_t out_len) {
    out[0] = '\0';
    char path[SELF_UPDATE_PATH_CAP];
    size_t at = str_append(path, sizeof(path), 0, exe_dir);
    str_append(path, sizeof(path), at, "/VERSION");

    int fd = open(path, O_RDONLY);
    if (fd < 0) return;
    ssize_t got = read(fd, out, out_len - 1);
    close(fd);
    if (got <= 0) return;
    out[got] = '\0';
    /* Only the first line is the release. */
    char *nl = strchr(out, '\n');
    if (nl) *nl = '\0';
}

void self_update_url(const char *product, const char *platform, char *out, size_t out_len) {
    size_t at = str_append(out, out_len, 0, SKYTALE_RELEASE_URL_BASE);
    at = str_append(out, out_len, at, "/");
    at = str_append(out, out_len, at, product);
    at = str_append(out, out_len, at, "-");
    at = str_append(out, out_len, at, platform);
    str_append(out, out_len, at, ".version");
}

void self_update_release_from_body(const char *body, size_t len,
                                   char *out, size_t out_len) {
    size_t n = len < out_len - 1 ? len : out_len - 1;
    memcpy(out, body, n);
    char *end = out + n;
    while (end > out && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' '))
        end--;
    *end = '\0';
}
