/* The environment variables the client reads, read once at startup and
 * passed down as raw strings. Each consumer decides what its value means. */
#ifndef SKYTALE_CLIENT_PROCESS_ENV_H
#define SKYTALE_CLIENT_PROCESS_ENV_H

/* A member is NULL when its variable is unset. */
typedef struct {
    const char *user;          /* USER */
    const char *logname;       /* LOGNAME */
    const char *skytale_home;  /* SKYTALE_HOME */
    const char *home;          /* HOME */
    const char *api_key;       /* SKYTALE_API_KEY */
    const char *no_update;     /* SKYTALE_NO_UPDATE */
    const char *config_home;   /* XDG_CONFIG_HOME */
} ClientProcessEnv;

/* The one read site for each variable. */
ClientProcessEnv client_process_env_from_process(void);

#endif /* SKYTALE_CLIENT_PROCESS_ENV_H */
