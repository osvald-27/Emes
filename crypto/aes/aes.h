/*
 * crypto/aes/aes.h  –  AES-128 in CBC mode
 *
 * AES (Advanced Encryption Standard) is a SYMMETRIC cipher:
 * the same 16-byte key encrypts AND decrypts.
 *
 * Mental model
 * ────────────
 *   Plaintext block (16 bytes)
 *       │
 *       ▼
 *   ┌──────────┐
 *   │ Round 0  │  AddRoundKey  (XOR with key)
 *   ├──────────┤
 *   │ Round 1  │  SubBytes → ShiftRows → MixColumns → AddRoundKey
 *   │   ...    │  (repeated 9 times)
 *   ├──────────┤
 *   │ Round 10 │  SubBytes → ShiftRows → AddRoundKey  (no MixColumns)
 *   └──────────┘
 *       │
 *       ▼
 *   Ciphertext block (16 bytes)
 *
 * CBC (Cipher Block Chaining) chains blocks so identical plaintext
 * blocks produce different ciphertext – prevents pattern leakage.
 */
#ifndef AES_H
#define AES_H

#include <stdint.h>
#include <stddef.h>

#define AES_KEY_SIZE   16   /* 128 bits */
#define AES_BLOCK_SIZE 16   /* 128 bits */
#define AES_ROUNDS     10

typedef struct {
    uint8_t round_keys[11][4][4];  /* 11 round keys, each a 4×4 byte grid */
} AES_CTX;

/* Derive 11 round keys from the 16-byte master key */
void aes_init(AES_CTX *ctx, const uint8_t key[AES_KEY_SIZE]);

/* Single-block encrypt / decrypt (in-place) */
void aes_encrypt_block(const AES_CTX *ctx, uint8_t block[AES_BLOCK_SIZE]);
void aes_decrypt_block(const AES_CTX *ctx, uint8_t block[AES_BLOCK_SIZE]);

/* CBC mode – len must be a multiple of AES_BLOCK_SIZE */
void aes_cbc_encrypt(const AES_CTX *ctx, uint8_t iv[AES_BLOCK_SIZE],
                     const uint8_t *in, uint8_t *out, size_t len);
void aes_cbc_decrypt(const AES_CTX *ctx, uint8_t iv[AES_BLOCK_SIZE],
                     const uint8_t *in, uint8_t *out, size_t len);

/* PKCS#7 padding helpers */
size_t aes_pkcs7_pad  (const uint8_t *in, size_t inlen,
                        uint8_t *out, size_t outmax);
size_t aes_pkcs7_unpad(const uint8_t *in, size_t inlen, uint8_t *out);

#endif /* AES_H */
