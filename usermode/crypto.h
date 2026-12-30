/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Small self-contained crypto for the RT2870 user-mode prototype:
 * SHA-1, SHA-256, HMAC, PBKDF2, the 802.11 PRF/KDFs, AES-128,
 * AES key wrap/unwrap (RFC 3394), AES-CCMP (802.11) and AES-CMAC
 * (BIP / EAPOL-Key MIC for SAE). No OS dependencies so host tests
 * can exercise it. Written from the public specifications
 * (FIPS 180-4, FIPS 197, RFC 2104/3394/3610, IEEE 802.11).
 * Not constant-time; this is a prototype driver, not a vault.
 */
#ifndef RT2870_CRYPTO_H
#define RT2870_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---------------- SHA-1 ---------------- */
typedef struct {
    uint32_t h[5];
    uint64_t len;
    uint8_t buf[64];
    size_t buflen;
} rt_sha1_ctx;

static inline uint32_t rt_rol32(uint32_t x, int n)
{
    return (x << n) | (x >> (32 - n));
}
static inline uint32_t rt_ror32(uint32_t x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static inline void rt_sha1_block(rt_sha1_ctx *c, const uint8_t *p)
{
    uint32_t w[80];
    uint32_t a, b, cc, d, e;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
               ((uint32_t)p[i * 4 + 2] << 8) | p[i * 4 + 3];
    for (i = 16; i < 80; i++)
        w[i] = rt_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
    for (i = 0; i < 80; i++) {
        uint32_t f, k, t;
        if (i < 20)      { f = (b & cc) | (~b & d);          k = 0x5a827999; }
        else if (i < 40) { f = b ^ cc ^ d;                   k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdc; }
        else             { f = b ^ cc ^ d;                   k = 0xca62c1d6; }
        t = rt_rol32(a, 5) + f + e + k + w[i];
        e = d; d = cc; cc = rt_rol32(b, 30); b = a; a = t;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

static inline void rt_sha1_init(rt_sha1_ctx *c)
{
    c->h[0] = 0x67452301; c->h[1] = 0xefcdab89; c->h[2] = 0x98badcfe;
    c->h[3] = 0x10325476; c->h[4] = 0xc3d2e1f0;
    c->len = 0; c->buflen = 0;
}

static inline void rt_sha1_update(rt_sha1_ctx *c, const void *data,
                                  size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take; p += take; len -= take;
        if (c->buflen == 64) {
            rt_sha1_block(c, c->buf);
            c->buflen = 0;
        }
    }
}

static inline void rt_sha1_final(rt_sha1_ctx *c, uint8_t out[20])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    int i;
    rt_sha1_update(c, &pad, 1);
    pad = 0;
    while (c->buflen != 56)
        rt_sha1_update(c, &pad, 1);
    {
        uint8_t lb[8];
        for (i = 0; i < 8; i++)
            lb[i] = (uint8_t)(bits >> (56 - 8 * i));
        /* feed length without touching c->len bookkeeping effect */
        for (i = 0; i < 8; i++) {
            c->buf[c->buflen++] = lb[i];
            if (c->buflen == 64) {
                rt_sha1_block(c, c->buf);
                c->buflen = 0;
            }
        }
    }
    for (i = 0; i < 5; i++) {
        out[i * 4]     = (uint8_t)(c->h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(c->h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(c->h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)c->h[i];
    }
}

static inline void rt_sha1(const void *data, size_t len, uint8_t out[20])
{
    rt_sha1_ctx c;
    rt_sha1_init(&c);
    rt_sha1_update(&c, data, len);
    rt_sha1_final(&c, out);
}

/* ---------------- SHA-256 ---------------- */
typedef struct {
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
    size_t buflen;
} rt_sha256_ctx;

static inline void rt_sha256_block(rt_sha256_ctx *c, const uint8_t *p)
{
    static const uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
        0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
        0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,
        0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
        0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
        0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,
        0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
        0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
        0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    uint32_t w[64];
    uint32_t a,b,cc,d,e,f,g,h;
    int i;
    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t s0 = rt_ror32(w[i-15],7) ^ rt_ror32(w[i-15],18) ^
                      (w[i-15] >> 3);
        uint32_t s1 = rt_ror32(w[i-2],17) ^ rt_ror32(w[i-2],19) ^
                      (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=c->h[0]; b=c->h[1]; cc=c->h[2]; d=c->h[3];
    e=c->h[4]; f=c->h[5]; g=c->h[6]; h=c->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t S1 = rt_ror32(e,6) ^ rt_ror32(e,11) ^ rt_ror32(e,25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = rt_ror32(a,2) ^ rt_ror32(a,13) ^ rt_ror32(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->h[0]+=a; c->h[1]+=b; c->h[2]+=cc; c->h[3]+=d;
    c->h[4]+=e; c->h[5]+=f; c->h[6]+=g; c->h[7]+=h;
}

static inline void rt_sha256_init(rt_sha256_ctx *c)
{
    c->h[0]=0x6a09e667; c->h[1]=0xbb67ae85; c->h[2]=0x3c6ef372;
    c->h[3]=0xa54ff53a; c->h[4]=0x510e527f; c->h[5]=0x9b05688c;
    c->h[6]=0x1f83d9ab; c->h[7]=0x5be0cd19;
    c->len = 0; c->buflen = 0;
}

static inline void rt_sha256_update(rt_sha256_ctx *c, const void *data,
                                    size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    c->len += len;
    while (len) {
        size_t take = 64 - c->buflen;
        if (take > len) take = len;
        memcpy(c->buf + c->buflen, p, take);
        c->buflen += take; p += take; len -= take;
        if (c->buflen == 64) {
            rt_sha256_block(c, c->buf);
            c->buflen = 0;
        }
    }
}

static inline void rt_sha256_final(rt_sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->len * 8;
    uint8_t pad = 0x80;
    int i;
    rt_sha256_update(c, &pad, 1);
    pad = 0;
    while (c->buflen != 56)
        rt_sha256_update(c, &pad, 1);
    for (i = 0; i < 8; i++) {
        c->buf[c->buflen++] = (uint8_t)(bits >> (56 - 8 * i));
        if (c->buflen == 64) {
            rt_sha256_block(c, c->buf);
            c->buflen = 0;
        }
    }
    for (i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(c->h[i] >> 24);
        out[i*4+1] = (uint8_t)(c->h[i] >> 16);
        out[i*4+2] = (uint8_t)(c->h[i] >> 8);
        out[i*4+3] = (uint8_t)c->h[i];
    }
}

static inline void rt_sha256(const void *data, size_t len, uint8_t out[32])
{
    rt_sha256_ctx c;
    rt_sha256_init(&c);
    rt_sha256_update(&c, data, len);
    rt_sha256_final(&c, out);
}

/* ---------------- HMAC ---------------- */
static inline void rt_hmac_sha1(const uint8_t *key, size_t key_len,
                                const uint8_t *data, size_t data_len,
                                uint8_t out[20])
{
    uint8_t k[64], ipad[64], opad[64], inner[20];
    rt_sha1_ctx c;
    size_t i;
    memset(k, 0, sizeof(k));
    if (key_len > 64)
        rt_sha1(key, key_len, k);
    else
        memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    rt_sha1_init(&c);
    rt_sha1_update(&c, ipad, 64);
    rt_sha1_update(&c, data, data_len);
    rt_sha1_final(&c, inner);
    rt_sha1_init(&c);
    rt_sha1_update(&c, opad, 64);
    rt_sha1_update(&c, inner, 20);
    rt_sha1_final(&c, out);
}

static inline void rt_hmac_sha256(const uint8_t *key, size_t key_len,
                                  const uint8_t *data, size_t data_len,
                                  uint8_t out[32])
{
    uint8_t k[64], ipad[64], opad[64], inner[32];
    rt_sha256_ctx c;
    size_t i;
    memset(k, 0, sizeof(k));
    if (key_len > 64)
        rt_sha256(key, key_len, k);
    else
        memcpy(k, key, key_len);
    for (i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k[i] ^ 0x36);
        opad[i] = (uint8_t)(k[i] ^ 0x5c);
    }
    rt_sha256_init(&c);
    rt_sha256_update(&c, ipad, 64);
    rt_sha256_update(&c, data, data_len);
    rt_sha256_final(&c, inner);
    rt_sha256_init(&c);
    rt_sha256_update(&c, opad, 64);
    rt_sha256_update(&c, inner, 32);
    rt_sha256_final(&c, out);
}

/* PBKDF2-HMAC-SHA1 (WPA2-PSK PMK derivation). */
static inline void rt_pbkdf2_sha1(const uint8_t *pass, size_t pass_len,
                                  const uint8_t *salt, size_t salt_len,
                                  int iterations,
                                  uint8_t *out, size_t out_len)
{
    uint32_t block = 1;
    while (out_len) {
        uint8_t msg[128], u[20], t[20];
        size_t take = out_len > 20 ? 20 : out_len;
        int i, j;
        if (salt_len > sizeof(msg) - 4)
            salt_len = sizeof(msg) - 4;
        memcpy(msg, salt, salt_len);
        msg[salt_len]     = (uint8_t)(block >> 24);
        msg[salt_len + 1] = (uint8_t)(block >> 16);
        msg[salt_len + 2] = (uint8_t)(block >> 8);
        msg[salt_len + 3] = (uint8_t)block;
        rt_hmac_sha1(pass, pass_len, msg, salt_len + 4, u);
        memcpy(t, u, 20);
        for (i = 1; i < iterations; i++) {
            rt_hmac_sha1(pass, pass_len, u, 20, u);
            for (j = 0; j < 20; j++)
                t[j] ^= u[j];
        }
        memcpy(out, t, take);
        out += take;
        out_len -= take;
        block++;
    }
}

/* 802.11 PRF (SHA-1 based, for WPA2 PTK): PRF(key, label, data)
 * with label || 0x00 || data || counter appended per iteration. */
static inline void rt_prf_sha1(const uint8_t *key, size_t key_len,
                               const char *label,
                               const uint8_t *data, size_t data_len,
                               uint8_t *out, size_t out_len)
{
    size_t label_len = strlen(label);
    uint8_t counter = 0;
    while (out_len) {
        uint8_t msg[256];
        uint8_t digest[20];
        size_t pos = 0, take = out_len > 20 ? 20 : out_len;
        memcpy(msg + pos, label, label_len); pos += label_len;
        msg[pos++] = 0;
        if (data_len > sizeof(msg) - pos - 1)
            data_len = sizeof(msg) - pos - 1;
        memcpy(msg + pos, data, data_len); pos += data_len;
        msg[pos++] = counter++;
        rt_hmac_sha1(key, key_len, msg, pos, digest);
        memcpy(out, digest, take);
        out += take;
        out_len -= take;
    }
}

/* 802.11 KDF with SHA-256 (KDF-Hash-Length): counter (LE16, from 1)
 * || label || context || length-in-bits (LE16), HMAC-SHA256.
 * Used for SAE PTK derivation and SAE internal KDFs (sha256_prf_bits
 * in hostap terms, which is the same construction). */
static inline void rt_kdf_sha256(const uint8_t *key, size_t key_len,
                                 const char *label,
                                 const uint8_t *context, size_t context_len,
                                 uint8_t *out, size_t out_len)
{
    size_t label_len = strlen(label);
    uint16_t counter = 1;
    size_t done = 0;
    while (done < out_len) {
        uint8_t msg[512];
        uint8_t digest[32];
        size_t pos = 0, take = out_len - done > 32 ? 32 : out_len - done;
        msg[pos++] = (uint8_t)counter;
        msg[pos++] = (uint8_t)(counter >> 8);
        memcpy(msg + pos, label, label_len); pos += label_len;
        if (context_len > sizeof(msg) - pos - 2)
            context_len = sizeof(msg) - pos - 2;
        memcpy(msg + pos, context, context_len); pos += context_len;
        msg[pos++] = (uint8_t)((out_len * 8) & 0xff);
        msg[pos++] = (uint8_t)(((out_len * 8) >> 8) & 0xff);
        rt_hmac_sha256(key, key_len, msg, pos, digest);
        memcpy(out + done, digest, take);
        done += take;
        counter++;
    }
}

/* ---------------- AES-128 ---------------- */
static const uint8_t rt_aes_sbox[256] = {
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
static const uint8_t rt_aes_inv_sbox[256] = {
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

typedef struct { uint8_t rk[11][16]; } rt_aes_ctx;

static inline uint8_t rt_xtime(uint8_t x)
{
    return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static inline void rt_aes_key_expand(rt_aes_ctx *ctx, const uint8_t key[16])
{
    static const uint8_t rcon[10] =
        { 0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36 };
    int i, j;
    memcpy(ctx->rk[0], key, 16);
    for (i = 1; i < 11; i++) {
        uint8_t t[4];
        memcpy(t, ctx->rk[i-1] + 12, 4);
        /* RotWord + SubWord + Rcon */
        {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(rt_aes_sbox[t[1]] ^ rcon[i-1]);
            t[1] = rt_aes_sbox[t[2]];
            t[2] = rt_aes_sbox[t[3]];
            t[3] = rt_aes_sbox[tmp];
        }
        for (j = 0; j < 4; j++)
            ctx->rk[i][j] = (uint8_t)(ctx->rk[i-1][j] ^ t[j]);
        for (j = 4; j < 16; j++)
            ctx->rk[i][j] = (uint8_t)(ctx->rk[i-1][j] ^ ctx->rk[i][j-4]);
    }
}

static inline void rt_aes_add_rk(uint8_t s[16], const uint8_t rk[16])
{
    int i;
    for (i = 0; i < 16; i++) s[i] ^= rk[i];
}

static inline void rt_aes_encrypt_block(const rt_aes_ctx *ctx,
                                        const uint8_t in[16],
                                        uint8_t out[16])
{
    uint8_t s[16];
    int round, i, r, c;
    memcpy(s, in, 16);
    rt_aes_add_rk(s, ctx->rk[0]);
    for (round = 1; round < 10; round++) {
        for (i = 0; i < 16; i++) s[i] = rt_aes_sbox[s[i]];
        /* ShiftRows: state is column-major, s[c*4+r] */
        for (r = 1; r < 4; r++) {
            uint8_t t[4];
            for (c = 0; c < 4; c++) t[c] = s[((c + r) % 4) * 4 + r];
            for (c = 0; c < 4; c++) s[c * 4 + r] = t[c];
        }
        /* MixColumns */
        for (c = 0; c < 4; c++) {
            uint8_t *x = s + c * 4;
            uint8_t a0=x[0], a1=x[1], a2=x[2], a3=x[3];
            x[0] = (uint8_t)(rt_xtime(a0) ^ (rt_xtime(a1) ^ a1) ^ a2 ^ a3);
            x[1] = (uint8_t)(a0 ^ rt_xtime(a1) ^ (rt_xtime(a2) ^ a2) ^ a3);
            x[2] = (uint8_t)(a0 ^ a1 ^ rt_xtime(a2) ^ (rt_xtime(a3) ^ a3));
            x[3] = (uint8_t)((rt_xtime(a0) ^ a0) ^ a1 ^ a2 ^ rt_xtime(a3));
        }
        rt_aes_add_rk(s, ctx->rk[round]);
    }
    for (i = 0; i < 16; i++) s[i] = rt_aes_sbox[s[i]];
    for (r = 1; r < 4; r++) {
        uint8_t t[4];
        for (c = 0; c < 4; c++) t[c] = s[((c + r) % 4) * 4 + r];
        for (c = 0; c < 4; c++) s[c * 4 + r] = t[c];
    }
    rt_aes_add_rk(s, ctx->rk[10]);
    memcpy(out, s, 16);
}

static inline uint8_t rt_gf_mul(uint8_t a, uint8_t b)
{
    uint8_t r = 0;
    while (b) {
        if (b & 1) r ^= a;
        a = rt_xtime(a);
        b >>= 1;
    }
    return r;
}

static inline void rt_aes_decrypt_block(const rt_aes_ctx *ctx,
                                        const uint8_t in[16],
                                        uint8_t out[16])
{
    uint8_t s[16];
    int round, i, r, c;
    memcpy(s, in, 16);
    rt_aes_add_rk(s, ctx->rk[10]);
    for (round = 9; round >= 1; round--) {
        for (r = 1; r < 4; r++) {
            uint8_t t[4];
            for (c = 0; c < 4; c++) t[c] = s[((c - r + 4) % 4) * 4 + r];
            for (c = 0; c < 4; c++) s[c * 4 + r] = t[c];
        }
        for (i = 0; i < 16; i++) s[i] = rt_aes_inv_sbox[s[i]];
        rt_aes_add_rk(s, ctx->rk[round]);
        for (c = 0; c < 4; c++) {
            uint8_t *x = s + c * 4;
            uint8_t a0=x[0], a1=x[1], a2=x[2], a3=x[3];
            x[0] = (uint8_t)(rt_gf_mul(a0,14) ^ rt_gf_mul(a1,11) ^
                             rt_gf_mul(a2,13) ^ rt_gf_mul(a3,9));
            x[1] = (uint8_t)(rt_gf_mul(a0,9) ^ rt_gf_mul(a1,14) ^
                             rt_gf_mul(a2,11) ^ rt_gf_mul(a3,13));
            x[2] = (uint8_t)(rt_gf_mul(a0,13) ^ rt_gf_mul(a1,9) ^
                             rt_gf_mul(a2,14) ^ rt_gf_mul(a3,11));
            x[3] = (uint8_t)(rt_gf_mul(a0,11) ^ rt_gf_mul(a1,13) ^
                             rt_gf_mul(a2,9) ^ rt_gf_mul(a3,14));
        }
    }
    for (r = 1; r < 4; r++) {
        uint8_t t[4];
        for (c = 0; c < 4; c++) t[c] = s[((c - r + 4) % 4) * 4 + r];
        for (c = 0; c < 4; c++) s[c * 4 + r] = t[c];
    }
    for (i = 0; i < 16; i++) s[i] = rt_aes_inv_sbox[s[i]];
    rt_aes_add_rk(s, ctx->rk[0]);
    memcpy(out, s, 16);
}

/* AES key unwrap (RFC 3394). in_len must be >= 24 and multiple of 8.
 * Returns plaintext length (in_len - 8) or -1 on integrity failure. */
static inline int rt_aes_unwrap(const uint8_t kek[16],
                                const uint8_t *in, size_t in_len,
                                uint8_t *out)
{
    rt_aes_ctx ctx;
    uint8_t a[8];
    size_t n, i;
    int j;
    if (in_len < 24 || (in_len % 8) != 0)
        return -1;
    n = in_len / 8 - 1;
    rt_aes_key_expand(&ctx, kek);
    memcpy(a, in, 8);
    memcpy(out, in + 8, n * 8);
    for (j = 5; j >= 0; j--) {
        for (i = n; i >= 1; i--) {
            uint8_t block[16], dec[16];
            uint64_t t = (uint64_t)n * (uint64_t)j + i;
            int k;
            memcpy(block, a, 8);
            for (k = 0; k < 8; k++)
                block[k] ^= (uint8_t)(t >> (56 - 8 * k));
            memcpy(block + 8, out + (i - 1) * 8, 8);
            rt_aes_decrypt_block(&ctx, block, dec);
            memcpy(a, dec, 8);
            memcpy(out + (i - 1) * 8, dec + 8, 8);
        }
    }
    {
        static const uint8_t iv[8] =
            { 0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6 };
        if (memcmp(a, iv, 8) != 0)
            return -1;
    }
    return (int)(n * 8);
}

/* AES-CMAC (RFC 4493), full 16-byte tag. */
static inline void rt_aes_cmac(const uint8_t key[16],
                               const uint8_t *data, size_t len,
                               uint8_t out[16])
{
    rt_aes_ctx ctx;
    uint8_t l[16], k1[16], k2[16], x[16], y[16], last[16];
    size_t blocks, i;
    int j;
    rt_aes_key_expand(&ctx, key);
    memset(x, 0, 16);
    rt_aes_encrypt_block(&ctx, x, l);
    for (j = 0; j < 16; j++) {
        k1[j] = (uint8_t)((l[j] << 1) |
                          (j < 15 ? (l[j + 1] >> 7) : 0));
    }
    if (l[0] & 0x80) k1[15] ^= 0x87;
    for (j = 0; j < 16; j++) {
        k2[j] = (uint8_t)((k1[j] << 1) |
                          (j < 15 ? (k1[j + 1] >> 7) : 0));
    }
    if (k1[0] & 0x80) k2[15] ^= 0x87;

    blocks = (len + 15) / 16;
    if (blocks == 0) blocks = 1;
    if (len > 0 && (len % 16) == 0) {
        for (j = 0; j < 16; j++)
            last[j] = (uint8_t)(data[(blocks - 1) * 16 + j] ^ k1[j]);
    } else {
        size_t rem = len - (blocks - 1) * 16;
        memset(last, 0, 16);
        if (rem) memcpy(last, data + (blocks - 1) * 16, rem);
        last[rem] = 0x80;
        for (j = 0; j < 16; j++) last[j] ^= k2[j];
    }
    memset(x, 0, 16);
    for (i = 0; i + 1 < blocks; i++) {
        for (j = 0; j < 16; j++) y[j] = (uint8_t)(x[j] ^ data[i * 16 + j]);
        rt_aes_encrypt_block(&ctx, y, x);
    }
    for (j = 0; j < 16; j++) y[j] = (uint8_t)(x[j] ^ last[j]);
    rt_aes_encrypt_block(&ctx, y, out);
}

/* ---------------- AES-CCMP (IEEE 802.11) ----------------
 * nonce: priority(1) || A2(6) || PN(6, big-endian on the wire in
 * the CCMP header; here pn is the 48-bit integer).
 * aad: constructed by caller per 802.11 (FC masked, A1, A2, A3,
 * SC masked, [A4], [QC]). MIC is 8 bytes. */
static inline void rt_ccmp_crypt(const uint8_t key[16],
                                 const uint8_t nonce[13],
                                 const uint8_t *aad, size_t aad_len,
                                 const uint8_t *in, size_t len,
                                 uint8_t *out, uint8_t mic[8],
                                 int encrypt)
{
    rt_aes_ctx ctx;
    uint8_t b[16], x[16], s[16];
    size_t i;
    int j;
    rt_aes_key_expand(&ctx, key);

    /* CBC-MAC over B0 || AAD blocks || plaintext */
    memset(b, 0, 16);
    b[0] = (uint8_t)((aad_len ? 0x40 : 0) | (2 << 3) | 1); /* M=8,L=2 */
    memcpy(b + 1, nonce, 13);
    b[14] = (uint8_t)(len >> 8);
    b[15] = (uint8_t)len;
    rt_aes_encrypt_block(&ctx, b, x);
    if (aad_len) {
        uint8_t block[16];
        size_t pos = 0;
        memset(block, 0, 16);
        block[0] = (uint8_t)(aad_len >> 8);
        block[1] = (uint8_t)aad_len;
        {
            size_t take = aad_len > 14 ? 14 : aad_len;
            memcpy(block + 2, aad, take);
            pos = take;
        }
        for (j = 0; j < 16; j++) block[j] ^= x[j];
        rt_aes_encrypt_block(&ctx, block, x);
        while (pos < aad_len) {
            size_t take = aad_len - pos > 16 ? 16 : aad_len - pos;
            memset(block, 0, 16);
            memcpy(block, aad + pos, take);
            for (j = 0; j < 16; j++) block[j] ^= x[j];
            rt_aes_encrypt_block(&ctx, block, x);
            pos += take;
        }
    }
    /* CTR keystream; S0 masks the MIC. Plaintext for CBC-MAC is
     * the decrypted data, so decrypt first when needed. */
    {
        uint8_t ctr[16];
        uint32_t counter = 1;
        size_t pos = 0;
        memset(ctr, 0, 16);
        ctr[0] = 1; /* L-1 = 1 */
        memcpy(ctr + 1, nonce, 13);
        rt_aes_encrypt_block(&ctx, ctr, s); /* S0 */
        while (pos < len) {
            size_t take = len - pos > 16 ? 16 : len - pos;
            ctr[14] = (uint8_t)(counter >> 8);
            ctr[15] = (uint8_t)counter;
            counter++;
            rt_aes_encrypt_block(&ctx, ctr, b);
            for (i = 0; i < take; i++)
                out[pos + i] = (uint8_t)(in[pos + i] ^ b[i]);
            pos += take;
        }
    }
    {
        const uint8_t *plain = encrypt ? in : out;
        size_t pos = 0;
        while (pos < len) {
            size_t take = len - pos > 16 ? 16 : len - pos;
            uint8_t block[16];
            memset(block, 0, 16);
            memcpy(block, plain + pos, take);
            for (j = 0; j < 16; j++) block[j] ^= x[j];
            rt_aes_encrypt_block(&ctx, block, x);
            pos += take;
        }
    }
    for (j = 0; j < 8; j++)
        mic[j] = (uint8_t)(x[j] ^ s[j]);
}

/* Build the CCMP nonce from priority + transmitter address + PN. */
static inline void rt_ccmp_nonce(uint8_t nonce[13], uint8_t priority,
                                 const uint8_t a2[6], uint64_t pn)
{
    int i;
    nonce[0] = priority;
    memcpy(nonce + 1, a2, 6);
    for (i = 0; i < 6; i++)
        nonce[7 + i] = (uint8_t)(pn >> (40 - 8 * i));
}

#endif /* RT2870_CRYPTO_H */
