/* The `signup` and `signup_code` MCP tools and the --signup and --signup-code
 * flags: a key for an agent, with no visit to the website. */
#include "signup_tool.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "client_config.h"
#include "egress_url_policy.h"
#include "json_walk.h"
#include "private_io.h"
#include "signup_state.h"
#include "str_append.h"

#define CODE_DIGITS 6
/* "sk_" and 32 hex characters. */
#define API_KEY_LEN 35
#define PATH_CAP 600
#define HTTP_OK 200
#define HTTP_GONE 410
#define HTTP_TOO_MANY 429
#define API_KEY_CHARS "sk_0123456789abcdef"

static const char ENTRIES[] =
    ",{\"name\":\"signup\","
    "\"description\":\"Sign up for a Skytale API key from here, with no website visit. Ask your "
    "user for their email address first: it is sent to Skytale, which mails them "
    "a 6-digit code. Then ask them for the code and call signup_code.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"email\":{\"type\":\"string\",\"description\":\"The user's email address.\"}},"
    "\"required\":[\"email\"]}}"
    ",{\"name\":\"signup_code\","
    "\"description\":\"Finish a signup: the 6-digit code from the email. Saves the "
    "API key to this machine's Skytale config; restart the Skytale MCP server to use it.\","
    "\"inputSchema\":{\"type\":\"object\",\"properties\":{"
    "\"code\":{\"type\":\"string\",\"description\":\"The 6-digit code.\"}},"
    "\"required\":[\"code\"]}}";

const char *signup_tool_list_entries(void) {
    return ENTRIES;
}

int signup_tool_claims(JsonStr name) {
    return json_str_eq(name, "signup") || json_str_eq(name, "signup_code");
}

static int email_shape(const char *email) {
    size_t n = strlen(email);
    const char *at = strchr(email, '@');
    return n > 0 && n <= SIGNUP_EMAIL_MAX && at && at != email && strchr(at + 1, '.') &&
           !strchr(at + 1, '@') && strcspn(email, " \t\r\n\",;<>()") == n;
}

static int all_of(const char *s, size_t n, const char *allowed) {
    return strlen(s) == n && strspn(s, allowed) == n;
}

static void pending_path(const char *home, char path[PATH_CAP]) {
    size_t at = str_append(path, PATH_CAP, 0, home);
    str_append(path, PATH_CAP, at, "/signup");
}

/* The sign-up as the pending file holds it: idle with no file, -1 for a file no state names. */
static int pending_load(const char *home, SignupState *state) {
    char path[PATH_CAP], text[SIGNUP_PENDING_CAP] = {0};
    pending_path(home, path);
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        (void)read(fd, text, sizeof(text) - 1);
        close(fd);
    }
    return signup_state_decode(text, state);
}

/* Writes the state: an awaiting one as its owner's file alone, idle as no file. */
static int pending_store(const char *home, const SignupState *state) {
    char path[PATH_CAP], text[SIGNUP_PENDING_CAP];
    pending_path(home, path);
    size_t len = signup_state_encode(state, text, sizeof(text));
    if (len == 0) {
        (void)unlink(path);
        return 0;
    }
    (void)mkdir(home, S_IRWXU);
    return write_private_file(path, text, len);
}

/* Steps the stored sign-up and stores what the table answers. -1: refused, or not stored. */
static int pending_advance(const char *home, SignupEvent event, const SignupState *mailed, SignupState *now) {
    SignupState from;
    /* A file no state names holds no sign-up: it is read as idle. */
    if (pending_load(home, &from) != 0) memset(&from, 0, sizeof(from));
    if (signup_step(&from, event, mailed, now) != 0) return -1;
    return signup_state_same(&from, now) ? 0 : pending_store(home, now);
}

/* The string member `name` of the reply when it is `len` chars of `allowed`. */
static int reply_field(const CurlBuf *resp, const char *name, size_t len, const char *allowed,
                       char *out) {
    JsonStr val, obj = {(const char *)resp->data, resp->len};
    if (!resp->data || !json_walk_find(obj, name, &val) || !json_walk_string(val, out, len + 1)) return -1;
    return all_of(out, len, allowed) ? 0 : -1;
}

static int post(const SignupDeps *deps, const char *path, const Strbuf *body, CurlBuf *resp) {
    memset(resp, 0, sizeof(*resp));
    if (body->len > EGRESS_SIGNUP_BODY_MAX) return -1;
    return deps->post(deps->ctx, path, (const uint8_t *)body->buf, body->len, resp);
}

static void failed(const CurlBuf *resp, const SignupDeps *deps, char *msg, size_t cap) {
    if (resp->http_code == HTTP_GONE)
        (void)snprintf(msg, cap, "That code is wrong or has expired. Check it, or run the signup again for a new one.");
    else if (resp->http_code == HTTP_TOO_MANY)
        (void)snprintf(msg, cap, "Too many attempts. Try again in an hour.");
    else if (resp->http_code)
        (void)snprintf(msg, cap, "Signup failed: HTTP %ld", resp->http_code);
    else
        (void)snprintf(msg, cap, "Signup failed: %s", deps->last_error[0] ? deps->last_error : "no answer");
}

/* SIGNUP_CODE_MAILED: the address and its token become the awaiting sign-up. */
static int code_mailed(const char *home, const char *email, const char *token) {
    SignupState brought = {0}, now;
    (void)snprintf(brought.email, sizeof(brought.email), "%s", email);
    (void)snprintf(brought.token, sizeof(brought.token), "%s", token);
    return pending_advance(home, SIGNUP_CODE_MAILED, &brought, &now);
}

int signup_request(const SignupDeps *deps, const char *email, char *msg, size_t cap) {
    if (!email_shape(email)) {
        (void)snprintf(msg, cap, "Enter a valid email address.");
        return -1;
    }
    Strbuf body;
    sb_init(&body);
    sb_adds(&body, "{\"email\":");
    json_emit_cstr(&body, email);
    sb_adds(&body, ",\"purpose\":\"signup\",\"delivery\":\"code\"}");
    CurlBuf resp;
    char token[SIGNUP_TOKEN_LEN + 1];
    int rc = post(deps, EGRESS_SIGNUP_REQUEST_PATH, &body, &resp);
    sb_free(&body);
    if (rc != 0 || resp.http_code != HTTP_OK || reply_field(&resp, "token", SIGNUP_TOKEN_LEN, SIGNUP_TOKEN_CHARS, token) != 0) {
        failed(&resp, deps, msg, cap);
        rc = -1;
    } else if (code_mailed(deps->home, email, token) != 0) {
        (void)snprintf(msg, cap, "Signup failed: cannot write %s/signup", deps->home);
        rc = -1;
    } else {
        (void)snprintf(msg, cap, "A 6-digit code was sent to %s. It expires in 15 minutes.", email);
    }
    free(resp.data);
    return rc;
}

static int redeemed(const SignupDeps *deps, const CurlBuf *resp, char *msg, size_t cap) {
    char key[API_KEY_LEN + 1];
    if (resp->http_code != HTTP_OK || reply_field(resp, "api_key", API_KEY_LEN, API_KEY_CHARS, key) != 0) {
        failed(resp, deps, msg, cap);
        return -1;
    }
    if (client_config_save_api_key(deps->home, key) != 0) {
        (void)snprintf(msg, cap, "Signed up, but %s/config could not be written. Your key: %s", deps->home, key);
        return -1;
    }
    SignupState done;
    (void)pending_advance(deps->home, SIGNUP_KEY_SAVED, NULL, &done);
    (void)snprintf(msg, cap, "Signed up. The API key is saved in %s/config; it was emailed to you too. "
                             "Restart the Skytale MCP server to use it.", deps->home);
    return 0;
}

int signup_redeem(const SignupDeps *deps, const char *code, char *msg, size_t cap) {
    SignupState waiting;
    if (!all_of(code, CODE_DIGITS, "0123456789")) {
        (void)snprintf(msg, cap, "The code is the 6 digits from the email.");
        return -1;
    }
    if (pending_advance(deps->home, SIGNUP_CODE_ENTERED, NULL, &waiting) != 0) {
        (void)snprintf(msg, cap, "No signup is waiting for a code here. Start one with your email first.");
        return -1;
    }
    Strbuf body;
    sb_init(&body);
    sb_adds(&body, "{\"email\":");
    json_emit_cstr(&body, waiting.email);
    sb_adds(&body, ",\"token\":");
    json_emit_cstr(&body, waiting.token);
    sb_adds(&body, ",\"code\":");
    json_emit_cstr(&body, code);
    sb_addc(&body, '}');
    CurlBuf resp;
    int rc = post(deps, EGRESS_SIGNUP_VERIFY_PATH, &body, &resp);
    sb_free(&body);
    if (rc == 0) {
        rc = redeemed(deps, &resp, msg, cap);
    } else {
        failed(&resp, deps, msg, cap);
    }
    free(resp.data);
    return rc;
}

void handle_signup_tool(JsonRpcReq *req, Strbuf *out, const SignupDeps *deps) {
    int code = json_str_eq(req->param_name, "signup_code");
    char *arg = json_str_dup(code ? req->param_code : req->param_email);
    char msg[SIGNUP_MSG_CAP];
    int rc = code ? signup_redeem(deps, arg, msg, sizeof(msg)) : signup_request(deps, arg, msg, sizeof(msg));
    free(arg);
    if (rc == 0) mcp_text_result(out, req->id, msg, strlen(msg));
    else mcp_error_text_result(out, req->id, msg);
}
