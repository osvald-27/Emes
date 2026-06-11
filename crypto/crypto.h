/*
 * crypto/crypto.h  –  Unified cryptographic interface for Emes
 *
 * The rest of the system (server, client) only sees THIS header.
 * It doesn't need to know whether AES or RSA is active – it just
 * calls crypto_encrypt() / crypto_decrypt() and the right cipher runs.
 *
 * This is the "Strategy" design pattern applied to cryptography.
 */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stdint.h>
#include <stddef.h>
#include "aes/aes.h"
#include "rsa/rsa.h"
#include "../config/config.h"

#define CRYPTO_MAX_PLAIN  4096
#define CRYPTO_MAX_CIPHER (CRYPTO_MAX_PLAIN * 8 + 16)   /* RSA expands 8×; AES adds ≤16 */

typedef struct {
    CryptoType   type;

    /* AES-128 CBC state */
    AES_CTX      aes_ctx;
    uint8_t      aes_key[16];
    uint8_t      aes_iv[16];   /* reset to this base IV before each message */

    /* RSA state */
    RSA_PubKey   rsa_pub;
    RSA_PrivKey  rsa_priv;
} CryptoCtx;

/*
 * Initialise context based on type.
 * seed = 0 → time-based seed for RSA key generation.
 */
void crypto_init(CryptoCtx *ctx, CryptoType type, uint64_t seed);

/*
 * Encrypt plaintext → ciphertext.
 * Returns bytes written to out, or 0 on error.
 *   AES: out = PKCS7-padded CBC ciphertext (same length structure as input)
 *   RSA: out = raw uint64_t values cast to bytes (8× input length)
 */
size_t crypto_encrypt(CryptoCtx *ctx,
                      const uint8_t *in,  size_t inlen,
                      uint8_t       *out, size_t outmax);

/*
 * Decrypt ciphertext → plaintext.
 * Returns plaintext length, or 0 on error.
 */
size_t crypto_decrypt(CryptoCtx *ctx,
                      const uint8_t *in,  size_t inlen,
                      uint8_t       *out, size_t outmax);

void crypto_print_keys(const CryptoCtx *ctx);

#endif /* CRYPTO_H */
