#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>

/* ChaCha20 */
void chacha20_block(uint32_t out[16], const uint32_t in[16]);
void chacha20_encrypt(const uint8_t key[32], const uint8_t nonce[12],
                      uint32_t counter, const uint8_t *in, uint8_t *out, size_t len);

/* HChaCha20 — derives a subkey for XChaCha20 */
void hchacha20(const uint8_t key[32], const uint8_t nonce[16], uint8_t subkey[32]);

/* Poly1305 MAC */
void poly1305_mac(const uint8_t *msg, size_t len,
                  const uint8_t key[32], uint8_t tag[16]);

/* XChaCha20-Poly1305 AEAD */
int xchacha20_poly1305_encrypt(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *plaintext, size_t pt_len,
    uint8_t *ciphertext, uint8_t tag[16]);

int xchacha20_poly1305_decrypt(
    const uint8_t key[32], const uint8_t nonce[24],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ciphertext, size_t ct_len,
    const uint8_t tag[16], uint8_t *plaintext);

/* X25519 key exchange */
void x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void x25519_scalarmult_base(uint8_t out[32], const uint8_t scalar[32]);

#endif
