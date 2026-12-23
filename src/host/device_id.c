#include "device_id.h"

#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

#define DEVICE_ID_IDENTITY_BUF_LEN 1024
#define DEVICE_ID_MACHINE_ID_BUF_LEN 256
#define DEVICE_ID_HEX_NIBBLE_SHIFT 4
#define DEVICE_ID_HEX_NIBBLE_MASK 0xf

const char *device_id_username(const char *user, const char *logname) {
    return user ? user : logname;
}

void device_id_compute(char out[DEVICE_ID_HEX_LEN + 1], DeviceIdMachineIdFn machine_id_fn,
                       const char *username) {
    /* "sky-dev-8f7a2c1e4b9d6053a7e1f284": a fixed domain separator, so the
     * fingerprint is reproducible. It is public by design. */
    static const unsigned char k[] = {
        0x73,0x6b,0x79,0x2d,0x64,0x65,0x76,0x2d,
        0x38,0x66,0x37,0x61,0x32,0x63,0x31,0x65,
        0x34,0x62,0x39,0x64,0x36,0x30,0x35,0x33,
        0x61,0x37,0x65,0x31,0x66,0x32,0x38,0x34
    };
    char identity[DEVICE_ID_IDENTITY_BUF_LEN] = {0};

    char machine_id[DEVICE_ID_MACHINE_ID_BUF_LEN] = {0};
    if (machine_id_fn && machine_id_fn(machine_id, sizeof(machine_id)) == 0)
        strncat(identity, machine_id, sizeof(identity) - 1);

    if (username) {
        strncat(identity, ":", sizeof(identity) - strlen(identity) - 1);
        strncat(identity, username, sizeof(identity) - strlen(identity) - 1);
    }

    unsigned char mac[SHA384_DIGEST_LENGTH];
    unsigned int mac_len = 0;
    HMAC(EVP_sha384(), k, sizeof(k),
         (unsigned char *)identity, strlen(identity), mac, &mac_len);

    static const char hex[] = "0123456789abcdef";
    size_t n = 0;
    for (unsigned int i = 0; i < mac_len; i++) {
        out[n++] = hex[mac[i] >> DEVICE_ID_HEX_NIBBLE_SHIFT];
        out[n++] = hex[mac[i] & DEVICE_ID_HEX_NIBBLE_MASK];
    }
    out[n] = '\0';
}
