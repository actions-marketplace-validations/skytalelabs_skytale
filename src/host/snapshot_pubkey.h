/* The snapshot ledger's signing public key. It is compiled in and never
 * fetched, so a compromised site or TLS/DNS chain cannot forge a record.
 * It is a separate pair from the release key (release_pubkey.h) and cannot
 * sign a release. RSA + SHA-384 so stock openssl(1) and LibreSSL verify it. */
#ifndef SKYTALE_SNAPSHOT_PUBKEY_H
#define SKYTALE_SNAPSHOT_PUBKEY_H

#define SKYTALE_SNAPSHOT_PUBKEY_PEM \
    "-----BEGIN PUBLIC KEY-----\n" \
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAtl555zt0bNr4QhQOHaoT\n" \
    "lqzUA+kVSPTL5DvymafL9i9L895pIBkBIjI3ECJ9TLs/0OExi58h3D4Ia7B7LWK/\n" \
    "X3j+B+7zeAjGC1h1rjA7YRldNPQLr3HE7KVOoIYaMr8e3MwKOPNH79Hc6QkRv/F2\n" \
    "x4o+ZbwLeMtBIoJLVgRIOWJGu1LFg6t6x0IWs43pLbnU4A3uzMXRxP8Ak98r7u52\n" \
    "UHM3SXvbGBYcpf9C6Mgm0U2LEE+gaIpAz+SvCyc+tsE8FJCqAs/9YZQfFyBRVtct\n" \
    "3rZO61WZVrNzNMrNrwDVzV7hBv8s6sPCKSopioFO1pRb7F+s25VzKEvgWczLvxqA\n" \
    "p9TZrDHYM6lfUBvdiEVNItgK+xqXqiy2wPIswMm54NT/n8wSWUdZXUQh7W2LdIQZ\n" \
    "iroGLwOH0EfYIv5EgCJeIX0rnJ+qF8CRFuHUoN7oBb4X91ZKoDmAjxQlvWxbP3CR\n" \
    "9D2qDhumxCl7C0OdhS2ZzZByEaoAGcGolj7l6kHoDUH13LmnbPQOv7WJRj/deE79\n" \
    "hkjR+uANj4ppTTpqGrp0Lp7t5Zn9srzxFLjKggkjFKiPK5r7zX6g7FDTxrQJO4xN\n" \
    "eTyAK6U0VV8je5pqM9H8uVz8Kk6ehfms/hSHDKUyCd3ncC+tiF2Hxas/guyVWmws\n" \
    "uR5ooqlKYjzWpKAQbeHXeNsCAwEAAQ==\n" \
    "-----END PUBLIC KEY-----\n"

#endif /* SKYTALE_SNAPSHOT_PUBKEY_H */
