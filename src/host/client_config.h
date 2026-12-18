/* The config file: $SKYTALE_HOME/config, else config in the product's home
 * directory. One key=value per line, every key optional, the file optional. */
#ifndef SKYTALE_CLIENT_CONFIG_H
#define SKYTALE_CLIENT_CONFIG_H

/* The keys the client reads. Each string is NULL when its line is absent
 * and otherwise owned by this struct for the life of the process. */
typedef struct {
    const char *api_key;      /* api_key= */
    const char *auto_update;  /* auto_update=off turns self-updating off; notify only tells */
} ClientConfig;

/* Read <skytale_home>/config into `out`, cleared first. An absent file leaves
 * every field NULL; unrecognised keys are ignored. */
void client_config_load(const char *skytale_home, ClientConfig *out);

/* The API key, never NULL: a non-empty `env_key` (SKYTALE_API_KEY) beats
 * the file's api_key=, which beats "". */
const char *client_config_api_key(const ClientConfig *cfg, const char *env_key);

/* Writes `api_key` as the config's api_key=, keeping its other lines; the
 * file is replaced whole and readable by its owner only. 0 on success. */
int client_config_save_api_key(const char *skytale_home, const char *api_key);

#endif /* SKYTALE_CLIENT_CONFIG_H */
