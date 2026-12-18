#ifndef SIGNUP_STATE_H
#define SIGNUP_STATE_H

#include <stddef.h>

/* A terminal sign-up's life between its two steps, as one closed type. The
 * state is the pending file's text; signup_step is the one transition table. */

#define SIGNUP_EMAIL_MAX 254
/* 32 random bytes, unpadded base64url, as the server mints it. */
#define SIGNUP_TOKEN_LEN 43
#define SIGNUP_TOKEN_CHARS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
#define SIGNUP_PENDING_CAP (SIGNUP_EMAIL_MAX + SIGNUP_TOKEN_LEN + 4)

typedef enum {
    SIGNUP_IDLE,          /* no sign-up is waiting: no pending file */
    SIGNUP_AWAITING_CODE, /* a code was mailed; email and token are held */
} SignupKind;

typedef struct {
    SignupKind kind;
    char email[SIGNUP_EMAIL_MAX + 1];
    char token[SIGNUP_TOKEN_LEN + 1];
} SignupState;

typedef enum {
    SIGNUP_CODE_MAILED,  /* the server answered a request with a token */
    SIGNUP_CODE_ENTERED, /* the holder gave a code to redeem */
    SIGNUP_KEY_SAVED,    /* the redeemed key is in the config */
    SIGNUP_EVENT_COUNT,
} SignupEvent;

/* The table. 0 and *to on a move; -1 on a pair it does not have, *to untouched.
 * `mailed` is read on SIGNUP_CODE_MAILED only: the address and token it brought. */
int signup_step(const SignupState *from, SignupEvent event, const SignupState *mailed, SignupState *to);

/* The pending file's text as a state; NULL or "" is idle. -1 for text no state names. */
int signup_state_decode(const char *text, SignupState *out);

/* The text an awaiting state is stored as, "<email>\n<token>\n"; its length, 0 for idle. */
size_t signup_state_encode(const SignupState *state, char *text, size_t cap);

/* Whether two states are the same state holding the same address and token. */
int signup_state_same(const SignupState *a, const SignupState *b);

#endif /* SIGNUP_STATE_H */
