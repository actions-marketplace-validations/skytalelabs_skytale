/* The device fingerprint `--setup` prints: a stable per-machine identifier
 * computed from an injected machine id and username. */
#ifndef DEVICE_ID_H
#define DEVICE_ID_H

#include <stddef.h>

/* Writes the machine's own identifier into `out`; returns 0 on success. */
typedef int (*DeviceIdMachineIdFn)(char *out, size_t out_len);

/* $USER, else $LOGNAME, else NULL. */
const char *device_id_username(const char *user, const char *logname);

/* Writes 64 hex chars plus a NUL: HMAC-SHA256 over "<machine-id>:<user>".
 * A failed machine id or NULL username drops that part. */
void device_id_compute(char out[65], DeviceIdMachineIdFn machine_id_fn,
                       const char *username);

#endif
