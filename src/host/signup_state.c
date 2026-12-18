/* The sign-up's transition table and the pending file's codec. No I/O here. */
#include "signup_state.h"

#include <stdio.h>
#include <string.h>

typedef enum { STAY, TO_IDLE, TO_AWAITING, ILLEGAL } Cell;

/* Rows are the state it is in, columns what happened. */
static const Cell TABLE[2][SIGNUP_EVENT_COUNT] = {
    [SIGNUP_IDLE] = {[SIGNUP_CODE_MAILED] = TO_AWAITING, [SIGNUP_CODE_ENTERED] = ILLEGAL, [SIGNUP_KEY_SAVED] = ILLEGAL},
    [SIGNUP_AWAITING_CODE] = {[SIGNUP_CODE_MAILED] = TO_AWAITING, [SIGNUP_CODE_ENTERED] = STAY, [SIGNUP_KEY_SAVED] = TO_IDLE},
};

int signup_step(const SignupState *from, SignupEvent event, const SignupState *mailed, SignupState *to) {
    switch (TABLE[from->kind][event]) {
    case STAY:
        *to = *from;
        return 0;
    case TO_IDLE:
        memset(to, 0, sizeof(*to));
        return 0;
    case TO_AWAITING:
        *to = *mailed;
        to->kind = SIGNUP_AWAITING_CODE;
        return 0;
    case ILLEGAL:
        break;
    }
    return -1;
}

int signup_state_decode(const char *text, SignupState *out) {
    memset(out, 0, sizeof(*out));
    if (!text || !text[0]) return 0;
    const char *nl = strchr(text, '\n');
    if (!nl || nl == text || nl - text > SIGNUP_EMAIL_MAX) return -1;
    size_t token_len = strcspn(nl + 1, "\n");
    if (token_len != SIGNUP_TOKEN_LEN || strspn(nl + 1, SIGNUP_TOKEN_CHARS) != SIGNUP_TOKEN_LEN) return -1;
    memcpy(out->email, text, (size_t)(nl - text));
    memcpy(out->token, nl + 1, SIGNUP_TOKEN_LEN);
    out->kind = SIGNUP_AWAITING_CODE;
    return 0;
}

size_t signup_state_encode(const SignupState *state, char *text, size_t cap) {
    text[0] = '\0';
    if (state->kind == SIGNUP_IDLE) return 0;
    return (size_t)snprintf(text, cap, "%s\n%s\n", state->email, state->token);
}

int signup_state_same(const SignupState *a, const SignupState *b) {
    return a->kind == b->kind && strcmp(a->email, b->email) == 0 && strcmp(a->token, b->token) == 0;
}
