#ifndef SKYTALE_VERIFY_SANDBOX_H
#define SKYTALE_VERIFY_SANDBOX_H

/* verify_sandbox.c's whole run: 0 when every escape was refused, 1 when
 * any was not, 2 when the probe cannot be found, 77 when it is missing and
 * `skip_when_missing`. */
int verify_sandbox_run(int argc, char **argv, int skip_when_missing);

#ifdef __linux__
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>

/* The verdict of seccomp program `f` on call `d`, read the way the kernel
 * runs it. An instruction it does not know, or a program with no return,
 * admits the call, so either fails the self-test's allowlist check. */
uint32_t verify_sandbox_filter_verdict(const struct sock_filter *f, size_t n,
                                       const struct seccomp_data *d);
#endif

#endif /* SKYTALE_VERIFY_SANDBOX_H */
