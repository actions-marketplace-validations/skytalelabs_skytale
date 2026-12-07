/*
 * The ML-DSA-87 release signing public key, compiled in beside the RSA-4096
 * key of release_pubkey.h: CNSA 2.0 wants software signing on ML-DSA, and the
 * release signature is the one artifact a quantum attacker forges rather than
 * reads. Every release carries both signatures; the private key is not in this
 * repository.
 */
#ifndef SKYTALE_RELEASE_MLDSA_PUBKEY_H
#define SKYTALE_RELEASE_MLDSA_PUBKEY_H

/* The pair is generated on the release machine
 * (openssl genpkey -algorithm ML-DSA-87) and its public half pasted here;
 * a release not signed by its private half is refused before publishing. */
#define SKYTALE_RELEASE_MLDSA_PUBKEY_PEM \
    "-----BEGIN PUBLIC KEY-----\n" \
    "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\n" \
    "VSJSXHi3EJ9yRwzNGASCosB17VQJcQ==\n" \
    "-----END PUBLIC KEY-----\n"

#endif /* SKYTALE_RELEASE_MLDSA_PUBKEY_H */
