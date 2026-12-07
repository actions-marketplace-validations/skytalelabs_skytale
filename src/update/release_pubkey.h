/*
 * The release signing public key (RSA-4096), compiled in and never fetched,
 * so a compromised release host cannot produce a tarball the client accepts.
 * RSA + SHA-256 via `openssl dgst`, because macOS's LibreSSL openssl(1)
 * cannot verify raw ed25519. The private key is not in this repository.
 */
#ifndef SKYTALE_RELEASE_PUBKEY_H
#define SKYTALE_RELEASE_PUBKEY_H

#define SKYTALE_RELEASE_PUBKEY_PEM \
    "-----BEGIN PUBLIC KEY-----\n" \
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEApxHARYmQho51Z9gEaqUX\n" \
    "eA+DpNA9n653FE6QT9SznyA2bsI36HZFH/qen2kgPeurbqChL6S1gjuAnyAiUMPi\n" \
    "IwcoPlaKT0KWKLjtNjlW0ZfQaL6DJKGAgnGBpyMVjRGHjWxmNBK1NCwQ9YdZXNIO\n" \
    "PeeRgDmuvTeDd2HhrLB+9bgwZOwGiXtsPgyU+4izIU/v4SQjE+b3trKagWwvtFof\n" \
    "rZjtIoxjJ0Ee2yureJ98Nm8/PRlFe0bqx0SLIBcPpIU2PofcxJhL2vFaSNpvGF5x\n" \
    "PlBhdBC3Hn9GynO2cIMdLkoUJyIUP+DpUixXnDHTq8rmjqUKbOCnez4wUF7yqmdG\n" \
    "H+G46Yb+3WpQKwWOztMZxEyqn3Nw2A2J6UPvXj2kl1HSGif0GhqqUSLME6qBzdGo\n" \
    "s/wfLLvA838Js6KeWnQafdC+A9PNfMuOsifCD/UziTeK6cmyRvJTjvDaBDgg/oDX\n" \
    "mgjEkdeivzHlOnDsHqyOCS/qFITkMnsCM248ldL9pl19/g0u6XL05cuPr8u4i/xV\n" \
    "HuyeBZaQvDMSHY0AUwI14itM5go67ymtVuXauChTuk82Nteq6sha3ntcd/Nnkm9h\n" \
    "gbuAxJwL8MmdY+B8LTpuUuJe4Q/umOr5FWcjF7mWK+yN5TeLPmQCnXcnjiKdO3G3\n" \
    "/jYwFVV09MVXeNgQXXATr3cCAwEAAQ==\n" \
    "-----END PUBLIC KEY-----\n"

#endif /* SKYTALE_RELEASE_PUBKEY_H */
