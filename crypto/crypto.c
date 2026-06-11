/*
 * crypto/crypto.c  –  dispatch layer between AES and RSA
 *
 * Key design decision: each call to crypto_encrypt/decrypt resets the AES IV
 * to a known base value.  In production you'd send a random IV alongside each
 * message; for now the fixed IV keeps the demo simple without changing the
 * learning value of watching ciphertext appear and disappear.
 */
#include <stdio.h>
#include <string.h>
#include "crypto.h"

/*
 * Default AES-128 key and IV.
 * In a real system these are negotiated via Diffie-Hellman or RSA key exchange
 * – that is exactly what crypto/key_distribution/ will implement.
 *
 * Key:  the standard FIPS-197 test vector key (recognisable in research papers)
 * IV:   sequential bytes 0x00..0x0f
 */
static const uint8_t DEFAULT_KEY[16] = {
    0x2b,0x7e,0x15,0x16, 0x28,0xae,0xd2,0xa6,
    0xab,0xf7,0x15,0x88, 0x09,0xcf,0x4f,0x3c
};
static const uint8_t DEFAULT_IV[16] = {
    0x00,0x01,0x02,0x03, 0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b, 0x0c,0x0d,0x0e,0x0f
};

/* ---- pretty-print a byte array as hex ---- */
static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("[crypto] %-10s : ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

/* ================================================================
 *  crypto_init
 * ================================================================ */
void crypto_init(CryptoCtx *ctx, CryptoType type, uint64_t seed) {
    ctx->type = type;

    if (type == CRYPTO_AES) {
        memcpy(ctx->aes_key, DEFAULT_KEY, 16);
        memcpy(ctx->aes_iv,  DEFAULT_IV,  16);
        aes_init(&ctx->aes_ctx, ctx->aes_key);
        printf("[crypto] AES-128-CBC ready.\n");
        print_hex("Key", ctx->aes_key, 16);
        print_hex("IV",  ctx->aes_iv,  16);
    } else {
        printf("[crypto] Generating RSA key pair ...\n");
        rsa_keygen(&ctx->rsa_pub, &ctx->rsa_priv, seed);
        rsa_print_keys(&ctx->rsa_pub, &ctx->rsa_priv);
    }
}

/* ================================================================
 *  crypto_encrypt
 * ================================================================ */
size_t crypto_encrypt(CryptoCtx *ctx,
                      const uint8_t *in,  size_t inlen,
                      uint8_t       *out, size_t outmax) {
    if (ctx->type == CRYPTO_AES) {
        static uint8_t padded[CRYPTO_MAX_CIPHER];
        size_t padlen = aes_pkcs7_pad(in, inlen, padded, sizeof(padded));
        if (padlen == 0 || padlen > outmax) return 0;

        /* Reset to base IV so both sides produce the same result */
        uint8_t iv[16];
        memcpy(iv, ctx->aes_iv, 16);
        aes_cbc_encrypt(&ctx->aes_ctx, iv, padded, out, padlen);
        return padlen;

    } else {
        /* RSA: each byte → one uint64_t (8 bytes on the wire) */
        size_t out_bytes = inlen * sizeof(uint64_t);
        if (out_bytes > outmax) return 0;
        rsa_encrypt_msg(&ctx->rsa_pub, in, inlen, (uint64_t *)out);
        return out_bytes;
    }
}

/* ================================================================
 *  crypto_decrypt
 * ================================================================ */
size_t crypto_decrypt(CryptoCtx *ctx,
                      const uint8_t *in,  size_t inlen,
                      uint8_t       *out, size_t outmax) {
    if (ctx->type == CRYPTO_AES) {
        if (inlen == 0 || inlen % AES_BLOCK_SIZE != 0 || inlen > outmax + 16) return 0;
        static uint8_t tmp[CRYPTO_MAX_CIPHER];
        uint8_t iv[16];
        memcpy(iv, ctx->aes_iv, 16);
        aes_cbc_decrypt(&ctx->aes_ctx, iv, in, tmp, inlen);
        return aes_pkcs7_unpad(tmp, inlen, out);

    } else {
        if (inlen % sizeof(uint64_t) != 0) return 0;
        size_t count = inlen / sizeof(uint64_t);
        if (count > outmax) return 0;
        rsa_decrypt_msg(&ctx->rsa_priv, (const uint64_t *)in, count, out);
        return count;
    }
}

/* ================================================================
 *  crypto_print_keys
 * ================================================================ */
void crypto_print_keys(const CryptoCtx *ctx) {
    if (ctx->type == CRYPTO_AES) {
        print_hex("AES Key", ctx->aes_key, 16);
        print_hex("AES IV",  ctx->aes_iv,  16);
    } else {
        rsa_print_keys(&ctx->rsa_pub, &ctx->rsa_priv);
    }
}
