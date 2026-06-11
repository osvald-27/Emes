/*
 * crypto/aes/aes.c  –  Full AES-128 implementation (educational)
 *
 * Every function is commented to explain WHAT it does and WHY it exists
 * in the cipher.  Not constant-time – do not use in production.
 *
 * Reference: FIPS 197 (the official AES spec, free from NIST).
 */
#include <string.h>
#include "aes.h"

/* ================================================================
 *  S-box  (forward substitution table)
 *
 *  Replaces each byte with a non-linear substitute from a fixed table.
 *  "Non-linear" is the key word: it breaks algebraic patterns that
 *  an attacker could exploit if we just used XOR everywhere.
 *
 *  The S-box is derived from the multiplicative inverse in GF(2^8)
 *  followed by an affine transform – but for implementation purposes
 *  we just hard-code the lookup table.
 * ================================================================ */
static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

/* Inverse S-box for decryption */
static const uint8_t inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

/* Round constants for key schedule */
static const uint8_t rcon[11] = {
    0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36
};

/* ================================================================
 *  GF(2^8) arithmetic  –  the math inside MixColumns
 *
 *  AES lives in a "Galois Field" where addition is XOR and
 *  multiplication wraps around modulo the irreducible polynomial
 *  x^8 + x^4 + x^3 + x + 1  (binary: 0x11b).
 *
 *  xtime(a) = a * 2 in GF(2^8):
 *    shift left by 1; if bit-7 was set, XOR with 0x1b to reduce.
 *
 *  gmul(a,b) = a * b in GF(2^8) via "Russian peasant" method:
 *    accumulate partial products while doubling a and halving b.
 * ================================================================ */
static inline uint8_t xtime(uint8_t a) {
    return (a & 0x80) ? ((uint8_t)((a << 1) ^ 0x1b)) : (uint8_t)(a << 1);
}

static inline uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        b >>= 1;
        a = xtime(a);
    }
    return p;
}

/* ================================================================
 *  Key Expansion (KeySchedule)
 *
 *  From one 16-byte master key we derive 11 round keys (each 16 bytes).
 *  The state is a 4-column × 4-row byte grid stored as
 *  round_keys[round][row][col].
 *
 *  Each new word w[i]:
 *    if i % 4 == 0:  w[i] = w[i-4] ^ SubWord(RotWord(w[i-1])) ^ Rcon[i/4]
 *    else:           w[i] = w[i-4] ^ w[i-1]
 * ================================================================ */
void aes_init(AES_CTX *ctx, const uint8_t key[AES_KEY_SIZE]) {
    /* Round key 0 = the master key itself (column-major layout) */
    for (int col = 0; col < 4; col++)
        for (int row = 0; row < 4; row++)
            ctx->round_keys[0][row][col] = key[col * 4 + row];

    for (int r = 1; r <= AES_ROUNDS; r++) {
        /* Step 1: take the last column of the previous round key */
        uint8_t tmp[4];
        for (int row = 0; row < 4; row++)
            tmp[row] = ctx->round_keys[r-1][row][3];

        /* Step 2: RotWord – rotate left by one byte: [a,b,c,d]→[b,c,d,a] */
        uint8_t t = tmp[0];
        tmp[0] = tmp[1]; tmp[1] = tmp[2]; tmp[2] = tmp[3]; tmp[3] = t;

        /* Step 3: SubWord – pass each byte through the S-box */
        for (int row = 0; row < 4; row++) tmp[row] = sbox[tmp[row]];

        /* Step 4: XOR with the round constant (only affects first byte) */
        tmp[0] ^= rcon[r];

        /* Step 5: first column = previous round's first column ^ tmp */
        for (int row = 0; row < 4; row++)
            ctx->round_keys[r][row][0] = ctx->round_keys[r-1][row][0] ^ tmp[row];

        /* Step 6: remaining columns – XOR new previous with old same */
        for (int col = 1; col < 4; col++)
            for (int row = 0; row < 4; row++)
                ctx->round_keys[r][row][col] =
                    ctx->round_keys[r-1][row][col] ^ ctx->round_keys[r][row][col-1];
    }
}

/* ================================================================
 *  The four round operations
 * ================================================================ */

/*
 * SubBytes – non-linear substitution.
 * Every byte in the 4x4 state is replaced by its S-box entry.
 * This is what makes AES hard to attack algebraically.
 */
static void sub_bytes(uint8_t s[4][4]) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            s[r][c] = sbox[s[r][c]];
}
static void inv_sub_bytes(uint8_t s[4][4]) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            s[r][c] = inv_sbox[s[r][c]];
}

/*
 * ShiftRows – diffusion across rows.
 * Row 0: no shift   Row 1: ←1   Row 2: ←2   Row 3: ←3
 * Ensures no column stays "local" after MixColumns.
 */
static void shift_rows(uint8_t s[4][4]) {
    uint8_t t;
    /* Row 1: one left */
    t=s[1][0]; s[1][0]=s[1][1]; s[1][1]=s[1][2]; s[1][2]=s[1][3]; s[1][3]=t;
    /* Row 2: two left (swap pairs) */
    t=s[2][0]; s[2][0]=s[2][2]; s[2][2]=t;
    t=s[2][1]; s[2][1]=s[2][3]; s[2][3]=t;
    /* Row 3: three left = one right */
    t=s[3][3]; s[3][3]=s[3][2]; s[3][2]=s[3][1]; s[3][1]=s[3][0]; s[3][0]=t;
}
static void inv_shift_rows(uint8_t s[4][4]) {
    uint8_t t;
    t=s[1][3]; s[1][3]=s[1][2]; s[1][2]=s[1][1]; s[1][1]=s[1][0]; s[1][0]=t;
    t=s[2][0]; s[2][0]=s[2][2]; s[2][2]=t;
    t=s[2][1]; s[2][1]=s[2][3]; s[2][3]=t;
    t=s[3][0]; s[3][0]=s[3][1]; s[3][1]=s[3][2]; s[3][2]=s[3][3]; s[3][3]=t;
}

/*
 * MixColumns – diffusion within each column.
 * Treats each column as a polynomial over GF(2^8) and multiplies
 * by a fixed matrix.  After this step, every output byte depends on
 * every input byte in that column.
 *
 *  [ 2 3 1 1 ]   [ s0 ]
 *  [ 1 2 3 1 ] × [ s1 ]   (multiplication in GF(2^8))
 *  [ 1 1 2 3 ]   [ s2 ]
 *  [ 3 1 1 2 ]   [ s3 ]
 */
static void mix_columns(uint8_t s[4][4]) {
    for (int c = 0; c < 4; c++) {
        uint8_t a=s[0][c], b=s[1][c], cc=s[2][c], d=s[3][c];
        s[0][c] = gmul(a,2)^gmul(b,3)^cc^d;
        s[1][c] = a^gmul(b,2)^gmul(cc,3)^d;
        s[2][c] = a^b^gmul(cc,2)^gmul(d,3);
        s[3][c] = gmul(a,3)^b^cc^gmul(d,2);
    }
}
static void inv_mix_columns(uint8_t s[4][4]) {
    for (int c = 0; c < 4; c++) {
        uint8_t a=s[0][c], b=s[1][c], cc=s[2][c], d=s[3][c];
        s[0][c] = gmul(a,0x0e)^gmul(b,0x0b)^gmul(cc,0x0d)^gmul(d,0x09);
        s[1][c] = gmul(a,0x09)^gmul(b,0x0e)^gmul(cc,0x0b)^gmul(d,0x0d);
        s[2][c] = gmul(a,0x0d)^gmul(b,0x09)^gmul(cc,0x0e)^gmul(d,0x0b);
        s[3][c] = gmul(a,0x0b)^gmul(b,0x0d)^gmul(cc,0x09)^gmul(d,0x0e);
    }
}

/*
 * AddRoundKey – XOR the state with the current round key.
 * XOR is its own inverse, so the same operation decrypts.
 */
static void add_round_key(uint8_t s[4][4], const uint8_t rk[4][4]) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            s[r][c] ^= rk[r][c];
}

/* ================================================================
 *  Block-level encrypt / decrypt
 * ================================================================ */
void aes_encrypt_block(const AES_CTX *ctx, uint8_t block[AES_BLOCK_SIZE]) {
    uint8_t s[4][4];
    /* Load block into column-major state: state[row][col] = block[col*4+row] */
    for (int col = 0; col < 4; col++)
        for (int row = 0; row < 4; row++)
            s[row][col] = block[col * 4 + row];

    add_round_key(s, ctx->round_keys[0]);

    for (int round = 1; round < AES_ROUNDS; round++) {
        sub_bytes(s);
        shift_rows(s);
        mix_columns(s);
        add_round_key(s, ctx->round_keys[round]);
    }
    /* Final round skips MixColumns */
    sub_bytes(s);
    shift_rows(s);
    add_round_key(s, ctx->round_keys[AES_ROUNDS]);

    for (int col = 0; col < 4; col++)
        for (int row = 0; row < 4; row++)
            block[col * 4 + row] = s[row][col];
}

void aes_decrypt_block(const AES_CTX *ctx, uint8_t block[AES_BLOCK_SIZE]) {
    uint8_t s[4][4];
    for (int col = 0; col < 4; col++)
        for (int row = 0; row < 4; row++)
            s[row][col] = block[col * 4 + row];

    add_round_key(s, ctx->round_keys[AES_ROUNDS]);

    for (int round = AES_ROUNDS - 1; round >= 1; round--) {
        inv_shift_rows(s);
        inv_sub_bytes(s);
        add_round_key(s, ctx->round_keys[round]);
        inv_mix_columns(s);
    }
    inv_shift_rows(s);
    inv_sub_bytes(s);
    add_round_key(s, ctx->round_keys[0]);

    for (int col = 0; col < 4; col++)
        for (int row = 0; row < 4; row++)
            block[col * 4 + row] = s[row][col];
}

/* ================================================================
 *  CBC Mode
 *
 *  Problem with raw block encryption (ECB mode):
 *    identical plaintext blocks → identical ciphertext blocks.
 *    An attacker can detect repeated patterns even without breaking AES.
 *
 *  CBC solution: XOR each plaintext block with the PREVIOUS ciphertext
 *  block before encrypting.  The very first block XORs with the IV
 *  (Initialization Vector), which should be random and unique per message.
 *
 *  Encrypt:  C[i] = AES_enc(P[i] XOR C[i-1])   C[-1] = IV
 *  Decrypt:  P[i] = AES_dec(C[i]) XOR C[i-1]    C[-1] = IV
 * ================================================================ */
void aes_cbc_encrypt(const AES_CTX *ctx, uint8_t iv[AES_BLOCK_SIZE],
                     const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t prev[AES_BLOCK_SIZE];
    memcpy(prev, iv, AES_BLOCK_SIZE);

    for (size_t i = 0; i < len; i += AES_BLOCK_SIZE) {
        uint8_t tmp[AES_BLOCK_SIZE];
        for (int j = 0; j < AES_BLOCK_SIZE; j++)
            tmp[j] = in[i + j] ^ prev[j];          /* XOR with previous */
        aes_encrypt_block(ctx, tmp);
        memcpy(out + i, tmp, AES_BLOCK_SIZE);
        memcpy(prev, tmp, AES_BLOCK_SIZE);           /* remember this ciphertext */
    }
    memcpy(iv, prev, AES_BLOCK_SIZE);               /* update IV for continuation */
}

void aes_cbc_decrypt(const AES_CTX *ctx, uint8_t iv[AES_BLOCK_SIZE],
                     const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t prev[AES_BLOCK_SIZE];
    memcpy(prev, iv, AES_BLOCK_SIZE);

    for (size_t i = 0; i < len; i += AES_BLOCK_SIZE) {
        uint8_t tmp[AES_BLOCK_SIZE];
        memcpy(tmp, in + i, AES_BLOCK_SIZE);
        aes_decrypt_block(ctx, tmp);
        for (int j = 0; j < AES_BLOCK_SIZE; j++)
            out[i + j] = tmp[j] ^ prev[j];
        memcpy(prev, in + i, AES_BLOCK_SIZE);
    }
    memcpy(iv, prev, AES_BLOCK_SIZE);
}

/* ================================================================
 *  PKCS#7 Padding
 *
 *  AES requires input length to be a multiple of 16.
 *  PKCS#7: append N bytes each with the value N, where
 *    N = 16 - (len % 16).   If already aligned, append 16 bytes of 0x10.
 *
 *  Example: "Hello" (5 bytes) → "Hello\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b\x0b"
 *  Unpadding: read the last byte, strip that many bytes.
 * ================================================================ */
size_t aes_pkcs7_pad(const uint8_t *in, size_t inlen,
                     uint8_t *out, size_t outmax) {
    uint8_t pad = (uint8_t)(16 - (inlen % 16));
    size_t  outlen = inlen + pad;
    if (outlen > outmax) return 0;
    memcpy(out, in, inlen);
    for (size_t i = inlen; i < outlen; i++) out[i] = pad;
    return outlen;
}

size_t aes_pkcs7_unpad(const uint8_t *in, size_t inlen, uint8_t *out) {
    if (inlen == 0 || inlen % AES_BLOCK_SIZE != 0) return 0;
    uint8_t pad = in[inlen - 1];
    if (pad == 0 || pad > 16) return 0;
    /* Verify all padding bytes are correct */
    for (size_t i = inlen - pad; i < inlen; i++)
        if (in[i] != pad) return 0;
    size_t outlen = inlen - pad;
    memcpy(out, in, outlen);
    out[outlen] = '\0';
    return outlen;
}
