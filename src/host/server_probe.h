/* What one authenticated request learned about the API key, and the word
 * the health tool reports. A refused key is reported as refused, distinct
 * from an unreachable server. */
#ifndef SKYTALE_SERVER_PROBE_H
#define SKYTALE_SERVER_PROBE_H

/* 401: unknown key; 403: refused key. A retry cannot change either. */
#define SERVER_PROBE_UNAUTHORIZED 401
#define SERVER_PROBE_FORBIDDEN 403

/* 1 when this status refused the credential itself. */
static inline int server_probe_key_refused(long http_code) {
    return http_code == SERVER_PROBE_UNAUTHORIZED || http_code == SERVER_PROBE_FORBIDDEN;
}

#define SERVER_PROBE_SERVER_ERROR 500

/* 1 when a GET is worth one more try: no status at all, or a 5xx. */
static inline int server_probe_worth_retrying(long http_code) {
    return http_code == 0 || http_code >= SERVER_PROBE_SERVER_ERROR;
}

/* What one authed probe of the server found. */
typedef enum {
    SERVER_PROBE_DOWN = 0,         /* no answer, or no 2xx body */
    SERVER_PROBE_UP = 1,           /* the server answered */
    SERVER_PROBE_KEY_REFUSED = 2,  /* it answered, refusing this API key */
} ServerProbe;

/* The verdict on one finished GET; `answered` is the caller's test of a
 * usable 2xx body. */
static inline ServerProbe server_probe_verdict(int answered, long http_code) {
    if (answered) return SERVER_PROBE_UP;
    return server_probe_key_refused(http_code) ? SERVER_PROBE_KEY_REFUSED : SERVER_PROBE_DOWN;
}

/* The word health prints for a verdict. */
static inline const char *server_probe_word(ServerProbe probe) {
    if (probe == SERVER_PROBE_UP) return "reachable";
    return probe == SERVER_PROBE_KEY_REFUSED ? "key refused" : "unreachable";
}

#endif /* SKYTALE_SERVER_PROBE_H */
