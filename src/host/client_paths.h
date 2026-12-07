/* The client's home directory and the directory its binary sits in. Only
 * client_resolve_exe_dir reads the process; the rest take their inputs. */
#ifndef SKYTALE_CLIENT_PATHS_H
#define SKYTALE_CLIENT_PATHS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Config, keys and cache live under SKYTALE_HOME when set, else
 * ~/.<product>, where <product> is the executable's name. */
void client_resolve_skytale_home(const char *configured, const char *home,
                                 const char *product, char *out, size_t out_len);

/* The binary's directory, where VERSION ships. `out` must be zeroed: a
 * failure leaves it untouched. */
void client_resolve_exe_dir(char *out, size_t out_len);

/* `path` cut back to its directory part, in place. A path with no slash
 * is left unchanged. */
void client_path_strip_filename(char *path);

#ifdef __cplusplus
}
#endif

#endif /* SKYTALE_CLIENT_PATHS_H */
