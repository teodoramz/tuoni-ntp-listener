#pragma once
#include <cstdint>
#include <cstddef>

void sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void xchacha20_poly1305_encrypt(const uint8_t key[32], const uint8_t nonce[24],
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *pt, size_t pt_len,
                                 uint8_t *ct, uint8_t tag[16]);
int xchacha20_poly1305_decrypt(const uint8_t key[32], const uint8_t nonce[24],
                                const uint8_t *aad, size_t aad_len,
                                const uint8_t *ct, size_t ct_len,
                                const uint8_t *tag,
                                uint8_t *pt);
void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void x25519_scalarmult_base(uint8_t out[32], const uint8_t scalar[32]);
void random_bytes(uint8_t *buf, size_t len);
