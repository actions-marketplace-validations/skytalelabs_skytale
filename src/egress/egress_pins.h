/* The pin values a request is admitted against: the policy fixed at init,
 * and the capture egress took from a server reply or a body it sent. The
 * types are in http_egress.h; the process-wide instance is in http_egress.c.
 */
#ifndef SKYTALE_EGRESS_PINS_H
#define SKYTALE_EGRESS_PINS_H

#include <stddef.h>
#include <stdint.h>

#include "http_egress.h"

/* Fix the destination, uuid, version and API key. First caller wins, so
 * later code cannot re-pin them. `server` is copied only if
 * egress_base_shape_ok admits it. */
void egress_policy_init(EgressPolicy *p, const EgressPolicySpec *spec);

/* "" is a pin too (no header is sent); a second call is ignored. */
void egress_policy_pin_index(EgressPolicy *p, const char *index);

/* Pin a second index the process may also name; "" or the first index's
 * name pins none. A second call is ignored. */
void egress_policy_pin_second_index(EgressPolicy *p, const char *index);

/* 1 when `req` carries X-Skytale-Index with exactly the second index: its
 * snapshot id, keys hash and warmup size are then the second capture's. */
int egress_names_second_index(const EgressPolicy *p, const EgressRequest *req);

/* Pin the routes the run may use; a second call is ignored. */
void egress_policy_pin_routes(EgressPolicy *p, unsigned routes);

/* Load the keys-hash a prior session stored, so a run without an upload
 * still pins X-Keys-Hash. Only 32-hex is accepted; an empty path clears it. */
void egress_capture_open_keys_hash(EgressCapture *c, const char *path);
int egress_capture_has_keys_hash(const EgressCapture *c);
int egress_capture_pins_keys_hash(const EgressCapture *c, const char *hex);

/* 1 and move the pin to `hex` when the store holds exactly that hash
 * (another local process uploaded keys); 0 leaves the pin unchanged. */
int egress_capture_adopt_keys_hash(EgressCapture *c, const char *hex);

/* Pin the keys-hash to SHA384(body)[:16] and persist it to the store. */
void egress_capture_keys_hash(EgressCapture *c, const uint8_t *body, size_t len);

/* Pin the snapshot id and warmup size from a /snapshot body that
 * snapshot_body.h accepts; otherwise both stay. */
void egress_capture_snapshot(EgressCapture *c, const char *body, size_t len);

/* Only an accepted (2xx) computation-key upload egress sent pins the
 * keys-hash, and only a 2xx /snapshot reply pins the snapshot id. */
void egress_capture_from_upload(EgressCapture *c, const char *url,
                                const EgressRequest *req, const CurlBuf *resp);
void egress_capture_from_response(EgressCapture *c, const char *url,
                                  const CurlBuf *resp);

#endif /* SKYTALE_EGRESS_PINS_H */
