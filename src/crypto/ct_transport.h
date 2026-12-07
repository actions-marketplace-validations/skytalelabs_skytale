/* Ciphertext to wire bytes and back. Neither entry takes a secret key or a plaintext. */
#pragma once

#include <cstddef>
#include <cstdint>

#include "crypto.h"

uint8_t* ct_encode(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct,
                   size_t* out_len);
int ct_decode(const uint8_t* bytes, size_t len,
              const lbcrypto::CryptoContext<lbcrypto::DCRTPoly>& cc,
              const lbcrypto::PublicKey<lbcrypto::DCRTPoly>& pk,
              lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct_out);
