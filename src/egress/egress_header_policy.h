/* The header allowlist: which headers the client can send, and what each
 * value may be. Every value is an exact constant, a value egress holds (a
 * credential, the build version, a value the server sent), or a bounded
 * shape, so no header can carry query text.
 */
#ifndef SKYTALE_EGRESS_HEADER_POLICY_H
#define SKYTALE_EGRESS_HEADER_POLICY_H

#include "http_egress.h"

/* The complete set of header names the client can send, NULL-terminated. */
extern const char *const EGRESS_ALLOWED_HEADERS[];

/* The header name of the i-th enforced rule, NULL past the last. */
const char *egress_header_rule_name(int i);

/* Every header must be allowed on this endpoint with a valid value. The URL
 * must already have passed egress_url_rule. */
EgressAdmit egress_admit_headers(const EgressPins *pins, const EgressRequest *req);

#endif /* SKYTALE_EGRESS_HEADER_POLICY_H */
