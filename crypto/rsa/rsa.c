/*
 * crypto/rsa/rsa.c  –  RSA implementation (educational, 32-bit modulus)
 *
 * Every mathematical building block is explained in plain language.
 * Follow along from top to bottom to understand the whole algorithm.
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "rsa.h"

/* ================================================================
 *  Linear Congruential Generator (LCG)  –  our pseudo-RNG
 *
 *  We need random numbers to generate primes.  A real system would
 *  use /dev/urandom, but for portability we use a classic LCG.
 *  Formula: state = state × A + C   (Knuth's constants)
 * ================================================================ */
static uint64_t lcg_state;

static void lcg_seed(uint64_t seed) {
    lcg_state = seed ? seed : (uint64_t)time(NULL) ^ 0xDEADBEEFULL;
}

static uint64_t lcg_next(void) {
    lcg_state = lcg_state * 6364136223846793005ULL + 1442695040888963407ULL;
    return lcg_state;
}

/* ================================================================
 *  Modular exponentiation:  base^exp mod m
 *
 *  Naively computing base^exp overflows instantly for large exp.
 *  Solution: "square and multiply" – only keep the remainder at each step.
 *
 *  Example: 3^13 mod 7
 *    13 in binary = 1101
 *    result = 1
 *    bit 3 set: result = (1×3) mod 7 = 3;   base = 3²  mod 7 = 2
 *    bit 2 set: result = (3×2) mod 7 = 6;   base = 2²  mod 7 = 4
 *    bit 1 clear:                            base = 4²  mod 7 = 2
 *    bit 0 set: result = (6×2) mod 7 = 5
 *    Answer: 5  (verify: 3^13 = 1594323 → 1594323 mod 7 = 5 ✓)
 *
 *  We use __uint128_t so (a × b) doesn't overflow for 64-bit operands.
 * ================================================================ */
static uint64_t mod_pow(uint64_t base, uint64_t exp, uint64_t mod) {
    if (mod == 1) return 0;
    uint64_t result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1)
            result = (uint64_t)((__uint128_t)result * base % mod);
        base = (uint64_t)((__uint128_t)base * base % mod);
        exp >>= 1;
    }
    return result;
}

/* ================================================================
 *  Miller-Rabin primality test
 *
 *  "Is n prime?"  Brute-force trial division is too slow for large n.
 *  Miller-Rabin is a probabilistic test: for each witness a, if
 *  n passes all checks it is "probably prime".
 *
 *  With the 12 witnesses below the test is DETERMINISTIC for all
 *  n < 3.3 × 10^24 – more than enough for our 32-bit modulus.
 * ================================================================ */
static int miller_rabin_witness(uint64_t n, uint64_t a) {
    if (n < 2)  return 0;
    if (n == 2) return 1;
    if (n % 2 == 0) return 0;

    /* Write n-1 as 2^r × d */
    uint64_t d = n - 1;
    int r = 0;
    while (d % 2 == 0) { d /= 2; r++; }

    uint64_t x = mod_pow(a % n, d, n);
    if (x == 1 || x == n - 1) return 1;

    for (int i = 0; i < r - 1; i++) {
        x = (uint64_t)((__uint128_t)x * x % n);
        if (x == n - 1) return 1;
    }
    return 0;
}

static int is_prime(uint64_t n) {
    if (n < 2)  return 0;
    if (n == 2 || n == 3 || n == 5 || n == 7) return 1;
    if (n % 2 == 0 || n % 3 == 0 || n % 5 == 0) return 0;

    static const uint64_t W[] = {2,3,5,7,11,13,17,19,23,29,31,37};
    for (int i = 0; i < 12; i++) {
        if (n == W[i]) return 1;
        if (!miller_rabin_witness(n, W[i])) return 0;
    }
    return 1;
}

/* Generate a random prime in [lo, hi) using the LCG */
static uint64_t gen_prime(uint64_t lo, uint64_t hi) {
    uint64_t range = hi - lo;
    for (;;) {
        uint64_t c = lo + (lcg_next() % range);
        if (c % 2 == 0) c++;     /* primes > 2 are odd */
        if (c >= hi) continue;
        if (is_prime(c)) return c;
    }
}

/* ================================================================
 *  Extended Euclidean Algorithm  →  modular inverse
 *
 *  Find x such that:  a × x ≡ 1 (mod m)
 *
 *  How: keep applying the GCD recurrence but track linear combinations.
 *  At the end, old_s × a + old_t × m = gcd(a, m).
 *  If gcd == 1, then old_s is our inverse (mod m).
 *
 *  This is used to find d from e: e × d ≡ 1 (mod φ(n))
 * ================================================================ */
static uint64_t mod_inverse(uint64_t a, uint64_t m) {
    int64_t old_r = (int64_t)a,  r = (int64_t)m;
    int64_t old_s = 1,           s = 0;
    while (r != 0) {
        int64_t q = old_r / r, tmp;
        tmp = r;   r   = old_r - q * r;   old_r = tmp;
        tmp = s;   s   = old_s - q * s;   old_s = tmp;
    }
    if (old_s < 0) old_s += (int64_t)m;
    return (uint64_t)old_s;
}

static uint64_t gcd(uint64_t a, uint64_t b) {
    while (b) { uint64_t t = b; b = a % b; a = t; }
    return a;
}

/* ================================================================
 *  Key Generation
 * ================================================================ */
void rsa_keygen(RSA_PubKey *pub, RSA_PrivKey *priv, uint64_t seed) {
    lcg_seed(seed);

    uint64_t p, q;
    /* 16-bit primes → n fits in 32 bits; each byte (0-255) safely < n */
    do {
        p = gen_prime(32771, 65521);
        q = gen_prime(32771, 65521);
    } while (p == q);

    uint64_t n   = p * q;
    uint64_t phi = (p - 1) * (q - 1);

    /* e = 65537 is the conventional public exponent (prime, fast to compute with) */
    uint64_t e = 65537;
    while (gcd(e, phi) != 1) e += 2;   /* fallback – rare with prime phi factors */

    uint64_t d = mod_inverse(e, phi);

    pub->n  = n;   pub->e  = e;
    priv->n = n;   priv->d = d;
}

/* ================================================================
 *  Encrypt / Decrypt
 * ================================================================ */
uint64_t rsa_encrypt_val(const RSA_PubKey *pub, uint64_t m) {
    return mod_pow(m, pub->e, pub->n);
}

uint64_t rsa_decrypt_val(const RSA_PrivKey *priv, uint64_t c) {
    return mod_pow(c, priv->d, priv->n);
}

void rsa_encrypt_msg(const RSA_PubKey *pub,
                     const uint8_t *in, size_t len,
                     uint64_t *out_enc) {
    for (size_t i = 0; i < len; i++)
        out_enc[i] = rsa_encrypt_val(pub, (uint64_t)in[i]);
}

void rsa_decrypt_msg(const RSA_PrivKey *priv,
                     const uint64_t *in, size_t len,
                     uint8_t *out_dec) {
    for (size_t i = 0; i < len; i++)
        out_dec[i] = (uint8_t)rsa_decrypt_val(priv, in[i]);
    out_dec[len] = '\0';
}

void rsa_print_keys(const RSA_PubKey *pub, const RSA_PrivKey *priv) {
    printf("[RSA] Public  key  →  n=%-12llu  e=%llu\n",
           (unsigned long long)pub->n, (unsigned long long)pub->e);
    printf("[RSA] Private key  →  n=%-12llu  d=%llu\n",
           (unsigned long long)priv->n, (unsigned long long)priv->d);
}
