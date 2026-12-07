/* Query traces print the plaintext query to stderr, so a release build
 * (SKYTALE_RELEASE_BUILD) compiles them out whatever the environment says.
 */
#ifndef SKYTALE_TRACE_BUILD_H
#define SKYTALE_TRACE_BUILD_H

#ifdef SKYTALE_RELEASE_BUILD
#define SKYTALE_TRACES_ENABLED 0
#else
#define SKYTALE_TRACES_ENABLED 1
#endif

#endif /* SKYTALE_TRACE_BUILD_H */
