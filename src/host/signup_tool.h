#ifndef SIGNUP_TOOL_H
#define SIGNUP_TOOL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "http_egress.h"   /* CurlBuf */
#include "json_rpc.h"
#include "mcp_response.h"

/* Sign-up from a terminal: an address is mailed a 6-digit code, and the code
 * with the token the request was answered with redeems an API key. */

/* The one network call this module makes, to `path`, injected. 0 when an
 * answer came back; *resp is initialized either way. */
typedef int (*SignupPost)(void *ctx, const char *path, const uint8_t *body, size_t len, CurlBuf *resp);

/* Room for any outcome message this module writes. */
#define SIGNUP_MSG_CAP 600

/* `home` holds the pending sign-up and the config the key is written to. */
typedef struct {
    SignupPost post;
    void *ctx;
    const char *home;
    const char *last_error;
} SignupDeps;

/* The comma-prefixed tools/list entries for signup and signup_code. */
const char *signup_tool_list_entries(void);

int signup_tool_claims(JsonStr name);

void handle_signup_tool(JsonRpcReq *req, Strbuf *out, const SignupDeps *deps);

/* --signup <email>: 0 when a code was mailed; the outcome goes to msg. */
int signup_request(const SignupDeps *deps, const char *email, char *msg, size_t cap);

/* --signup-code <code>: 0 when the key was saved; the outcome goes to msg. */
int signup_redeem(const SignupDeps *deps, const char *code, char *msg, size_t cap);

#endif /* SIGNUP_TOOL_H */
