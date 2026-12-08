/* The device fingerprint `--setup` prints: a stable per-machine identifier
 * computed from an injected machine id and username. */
#ifndef DEVICE_ID_H
#define DEVICE_ID_H

#include <stddef.h>

/* Writes the machine's own identifier into `out`; returns 0 on success. */
typedef int (*DeviceIdMachineIdFn)(char *out, size_t out_len);

/* $USER, else $LOGNAME, else NULL. */
const char *device_id_username(const char *user, const char *logname);

/* Hex digits of an HMAC-SHA384. */
#define DEVICE_ID_HEX_LEN 96

/* Writes the hex HMAC-SHA384 of "<machine-id>:<user>" plus a NUL.
 * A failed machine id or NULL username drops that part. */
void device_id_compute(char out[DEVICE_ID_HEX_LEN + 1], DeviceIdMachineIdFn machine_id_fn,
                       const char *username);

#endif
