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

#endif /* SKYTALE_CLIENT_CONFIG_H */
