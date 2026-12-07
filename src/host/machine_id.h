/* This host's stable identifier for the `--setup` fingerprint (device_id.h),
 * read in-process with no shell or subprocess. */
#ifndef SKYTALE_MACHINE_ID_H
#define SKYTALE_MACHINE_ID_H

#include <stddef.h>

/* The first line of `path` into out, newline dropped; -1 when missing or empty. */
int machine_id_from_file(const char *path, char *out, size_t out_len);

/* The IOPlatformUUID on macOS, /etc/machine-id elsewhere; -1 when none.
 * A DeviceIdMachineIdFn. */
int machine_id_read(char *out, size_t out_len);

#endif /* SKYTALE_MACHINE_ID_H */
