/*
 * crypto/rsa/rsa.h  –  RSA asymmetric encryption (educational)
 *
 * RSA is an ASYMMETRIC cipher: you encrypt with one key and decrypt
 * with a mathematically related but DIFFERENT key.
 *
 * Mental model
 * ────────────
 *   Key generation:
 *     1. Pick two large primes p and q
 *     2. n = p × q                      ← the modulus (public)
 *     3. φ(n) = (p-1)(q-1)              ← Euler's totient
 *     4. Pick e coprime to φ(n)         ← public exponent (usually 65537)
 *     5. d = modular_inverse(e, φ(n))   ← private exponent
 *
 *   Encrypt: c = m^e  mod n             ← anyone can do this (public key)
 *   Decrypt: m = c^d  mod n             ← only key owner can do this
 *
 *   Security: breaking RSA requires factoring n back into p and q.
 *             With large primes (2048+ bits) this is computationally infeasible.
 *
 * NOTE: This implementation uses 16-bit primes → 32-bit modulus.
 *       It is purely educational.  Real RSA uses 2048–4096 bit keys.
 *       Each plaintext byte is encrypted individually so m < n always holds.
 */
#ifndef RSA_H
#define RSA_H

#include <stdint.h>
#include <stddef.h>

typedef struct { uint64_t n; uint64_t e; } RSA_PubKey;
typedef struct { uint64_t n; uint64_t d; } RSA_PrivKey;

/* Generate a key pair.  seed → PRNG (0 = use time-based seed). */
void rsa_keygen(RSA_PubKey *pub, RSA_PrivKey *priv, uint64_t seed);

/* Single-value encrypt / decrypt */
uint64_t rsa_encrypt_val(const RSA_PubKey  *pub,  uint64_t m);
uint64_t rsa_decrypt_val(const RSA_PrivKey *priv, uint64_t c);

/*
 * Message-level helpers: encrypt/decrypt byte arrays.
 * Each byte is mapped to one uint64_t (8 bytes), so ciphertext is 8× larger.
 * out_enc must hold at least (len * sizeof(uint64_t)) bytes.
 * out_dec must hold at least len+1 bytes.
 */
void rsa_encrypt_msg(const RSA_PubKey  *pub,  const uint8_t *in, size_t len, uint64_t *out_enc);
void rsa_decrypt_msg(const RSA_PrivKey *priv, const uint64_t *in, size_t len, uint8_t *out_dec);

void rsa_print_keys(const RSA_PubKey *pub, const RSA_PrivKey *priv);

#endif /* RSA_H */
