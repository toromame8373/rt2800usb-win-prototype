/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * WPA3-SAE (Dragonfly, group 19 / NIST P-256, Hunting-and-Pecking
 * PWE derivation) for the RT2870 user-mode prototype, following
 * IEEE 802.11 SAE as implemented by hostap (read for the exact
 * constructions: pwd-seed key is MAX(MAC)||MIN(MAC), pwd-value =
 * KDF(pwd-seed, "SAE Hunting and Pecking", p), commit-element =
 * -(mask * PWE), keyseed = HMAC(0^32, K.x), KCK||PMK =
 * KDF(keyseed, "SAE KCK and PMK", (scalar+peer-scalar) mod r),
 * confirm = HMAC(KCK, sc || scalar || element || peer-scalar ||
 * peer-element)). Hash-to-Element (H2E) is not implemented.
 *
 * Field arithmetic is a simple 4x64-limb implementation with
 * __int128 products and generic reduction; plenty fast for one
 * handshake, not constant-time.
 */
#ifndef RT2870_SAE_H
#define RT2870_SAE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "crypto.h"

/* ---- 256-bit integers, little-endian limbs ---- */
typedef struct { uint64_t v[4]; } rt_bn;

static inline void rt_bn_zero(rt_bn *a) { memset(a, 0, sizeof(*a)); }
static inline int rt_bn_is_zero(const rt_bn *a)
{
    return !(a->v[0] | a->v[1] | a->v[2] | a->v[3]);
}
static inline int rt_bn_cmp(const rt_bn *a, const rt_bn *b)
{
    int i;
    for (i = 3; i >= 0; i--) {
        if (a->v[i] != b->v[i])
            return a->v[i] > b->v[i] ? 1 : -1;
    }
    return 0;
}
static inline void rt_bn_from_be(rt_bn *a, const uint8_t in[32])
{
    int i, j;
    for (i = 0; i < 4; i++) {
        uint64_t w = 0;
        for (j = 0; j < 8; j++)
            w = (w << 8) | in[(3 - i) * 8 + j];
        a->v[i] = w;
    }
}
static inline void rt_bn_to_be(const rt_bn *a, uint8_t out[32])
{
    int i, j;
    for (i = 0; i < 4; i++)
        for (j = 0; j < 8; j++)
            out[(3 - i) * 8 + j] = (uint8_t)(a->v[i] >> (56 - 8 * j));
}
/* a -= b, requires a >= b */
static inline void rt_bn_sub_raw(rt_bn *a, const rt_bn *b)
{
    unsigned __int128 borrow = 0;
    int i;
    for (i = 0; i < 4; i++) {
        unsigned __int128 cur = (unsigned __int128)a->v[i] - b->v[i] - borrow;
        a->v[i] = (uint64_t)cur;
        borrow = (cur >> 127) ? 1 : 0;
        /* underflow wraps to huge; detect via top bits */
        if ((int64_t)(cur >> 64) < 0)
            borrow = 1;
        else if (cur >> 64)
            borrow = 0;
    }
}
/* r = (a + b) mod m */
static inline void rt_bn_addmod(rt_bn *r, const rt_bn *a, const rt_bn *b,
                                const rt_bn *m)
{
    unsigned __int128 carry = 0;
    rt_bn t;
    int i;
    for (i = 0; i < 4; i++) {
        unsigned __int128 cur = (unsigned __int128)a->v[i] + b->v[i] + carry;
        t.v[i] = (uint64_t)cur;
        carry = cur >> 64;
    }
    if (carry || rt_bn_cmp(&t, m) >= 0)
        rt_bn_sub_raw(&t, m);
    *r = t;
}
/* r = (a - b) mod m */
static inline void rt_bn_submod(rt_bn *r, const rt_bn *a, const rt_bn *b,
                                const rt_bn *m)
{
    rt_bn t = *a;
    if (rt_bn_cmp(a, b) < 0) {
        unsigned __int128 carry = 0;
        int i;
        for (i = 0; i < 4; i++) {
            unsigned __int128 cur =
                (unsigned __int128)t.v[i] + m->v[i] + carry;
            t.v[i] = (uint64_t)cur;
            carry = cur >> 64;
        }
    }
    rt_bn_sub_raw(&t, b);
    *r = t;
}
/* r = (a * b) mod m via 512-bit product + bitwise reduction */
static inline void rt_bn_mulmod_generic(rt_bn *r, const rt_bn *a,
                                        const rt_bn *b, const rt_bn *m)
{
    uint64_t prod[8];
    rt_bn rem;
    int i, j, bit;
    memset(prod, 0, sizeof(prod));
    for (i = 0; i < 4; i++) {
        unsigned __int128 carry = 0;
        for (j = 0; j < 4; j++) {
            unsigned __int128 cur = (unsigned __int128)a->v[i] * b->v[j] +
                                    prod[i + j] + carry;
            prod[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        prod[i + 4] += (uint64_t)carry;
    }
    rt_bn_zero(&rem);
    for (bit = 511; bit >= 0; bit--) {
        /* rem = rem*2 + next bit */
        uint64_t carry = (prod[bit / 64] >> (bit % 64)) & 1;
        for (i = 0; i < 4; i++) {
            uint64_t next = rem.v[i] >> 63;
            rem.v[i] = (rem.v[i] << 1) | carry;
            carry = next;
        }
        if (carry || rt_bn_cmp(&rem, m) >= 0)
            rt_bn_sub_raw(&rem, m);
    }
    *r = rem;
}

/* Montgomery multiplication (CIOS) for odd moduli. The generic
 * bitwise reduction above is ~50x slower and SAE needs several
 * point multiplications inside AP retransmit timers. R = 2^256;
 * mulmod(a,b) = mont(mont(a, R^2 mod m), b). R^2 mod m is
 * computed once per modulus with the generic path and cached. */
static inline void rt_bn_mont_mul(rt_bn *r, const rt_bn *a,
                                  const rt_bn *b, const rt_bn *m,
                                  uint64_t n0prime)
{
    uint64_t t[6];
    int i, j;
    memset(t, 0, sizeof(t));
    for (i = 0; i < 4; i++) {
        unsigned __int128 carry = 0;
        uint64_t coef;
        for (j = 0; j < 4; j++) {
            unsigned __int128 cur = (unsigned __int128)t[j] +
                (unsigned __int128)a->v[i] * b->v[j] + carry;
            t[j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        {
            unsigned __int128 cur = (unsigned __int128)t[4] + carry;
            t[4] = (uint64_t)cur;
            t[5] = (uint64_t)(cur >> 64);
        }
        coef = t[0] * n0prime;
        carry = 0;
        for (j = 0; j < 4; j++) {
            unsigned __int128 cur = (unsigned __int128)t[j] +
                (unsigned __int128)coef * m->v[j] + carry;
            if (j > 0)
                t[j - 1] = (uint64_t)cur;
            carry = cur >> 64;
        }
        {
            unsigned __int128 cur = (unsigned __int128)t[4] + carry;
            t[3] = (uint64_t)cur;
            t[4] = t[5] + (uint64_t)(cur >> 64);
            t[5] = 0;
        }
    }
    for (i = 0; i < 4; i++)
        r->v[i] = t[i];
    if (t[4] || rt_bn_cmp(r, m) >= 0)
        rt_bn_sub_raw(r, m);
}

static inline void rt_bn_mulmod(rt_bn *r, const rt_bn *a, const rt_bn *b,
                                const rt_bn *m)
{
    static rt_bn cached_m, cached_r2;
    static uint64_t cached_n0;
    static int cached_valid;
    rt_bn t;
    if (!(m->v[0] & 1)) { /* even modulus (r-1): generic path */
        rt_bn_mulmod_generic(r, a, b, m);
        return;
    }
    if (!cached_valid || rt_bn_cmp(&cached_m, m) != 0) {
        /* R mod m = 2^256 mod m via repeated doubling, then square */
        rt_bn rmod;
        uint64_t inv;
        int i;
        rt_bn_zero(&rmod);
        rmod.v[0] = 1;
        for (i = 0; i < 256; i++)
            rt_bn_addmod(&rmod, &rmod, &rmod, m);
        rt_bn_mulmod_generic(&cached_r2, &rmod, &rmod, m);
        cached_m = *m;
        inv = 1;
        for (i = 0; i < 6; i++)
            inv = inv * (2 - m->v[0] * inv);
        cached_n0 = (uint64_t)(0 - inv);
        cached_valid = 1;
    }
    rt_bn_mont_mul(&t, a, &cached_r2, m, cached_n0);
    rt_bn_mont_mul(r, &t, b, m, cached_n0);
}

/* r = a^e mod m (e as 256-bit) */
static inline void rt_bn_powmod(rt_bn *r, const rt_bn *a, const rt_bn *e,
                                const rt_bn *m)
{
    rt_bn result, base = *a;
    int i;
    rt_bn_zero(&result);
    result.v[0] = 1;
    for (i = 255; i >= 0; i--) {
        rt_bn_mulmod(&result, &result, &result, m);
        if ((e->v[i / 64] >> (i % 64)) & 1)
            rt_bn_mulmod(&result, &result, &base, m);
    }
    *r = result;
}
/* r = a^-1 mod m (m prime, a != 0) via Fermat */
static inline void rt_bn_invmod(rt_bn *r, const rt_bn *a, const rt_bn *m)
{
    rt_bn e = *m;
    rt_bn two;
    rt_bn_zero(&two);
    two.v[0] = 2;
    rt_bn_sub_raw(&e, &two);
    rt_bn_powmod(r, a, &e, m);
}

/* ---- P-256 parameters ---- */
static const uint8_t rt_p256_p_be[32] = {
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff
};
static const uint8_t rt_p256_b_be[32] = {
    0x5a,0xc6,0x35,0xd8,0xaa,0x3a,0x93,0xe7,0xb3,0xeb,0xbd,0x55,
    0x76,0x98,0x86,0xbc,0x65,0x1d,0x06,0xb0,0xcc,0x53,0xb0,0xf6,
    0x3b,0xce,0x3c,0x3e,0x27,0xd2,0x60,0x4b
};
static const uint8_t rt_p256_r_be[32] = { /* group order */
    0xff,0xff,0xff,0xff,0x00,0x00,0x00,0x00,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xbc,0xe6,0xfa,0xad,0xa7,0x17,0x9e,0x84,
    0xf3,0xb9,0xca,0xc2,0xfc,0x63,0x25,0x51
};

typedef struct {
    rt_bn x, y;
    int infinity;
} rt_ec_point;

static inline void rt_ec_add(rt_ec_point *r, const rt_ec_point *p,
                             const rt_ec_point *q, const rt_bn *prime)
{
    rt_bn lambda, t1, t2, x3, y3;
    if (p->infinity) { *r = *q; return; }
    if (q->infinity) { *r = *p; return; }
    if (rt_bn_cmp(&p->x, &q->x) == 0) {
        rt_bn sum;
        rt_bn_addmod(&sum, &p->y, &q->y, prime);
        if (rt_bn_is_zero(&sum)) {
            r->infinity = 1;
            rt_bn_zero(&r->x); rt_bn_zero(&r->y);
            return;
        }
        /* lambda = (3*x^2 - 3) / (2*y)   (a = -3) */
        rt_bn_mulmod(&t1, &p->x, &p->x, prime);
        rt_bn_addmod(&t2, &t1, &t1, prime);
        rt_bn_addmod(&t1, &t2, &t1, prime); /* 3x^2 */
        {
            rt_bn three; rt_bn_zero(&three); three.v[0] = 3;
            rt_bn_submod(&t1, &t1, &three, prime);
        }
        rt_bn_addmod(&t2, &p->y, &p->y, prime);
        rt_bn_invmod(&t2, &t2, prime);
        rt_bn_mulmod(&lambda, &t1, &t2, prime);
    } else {
        rt_bn_submod(&t1, &q->y, &p->y, prime);
        rt_bn_submod(&t2, &q->x, &p->x, prime);
        rt_bn_invmod(&t2, &t2, prime);
        rt_bn_mulmod(&lambda, &t1, &t2, prime);
    }
    rt_bn_mulmod(&x3, &lambda, &lambda, prime);
    rt_bn_submod(&x3, &x3, &p->x, prime);
    rt_bn_submod(&x3, &x3, &q->x, prime);
    rt_bn_submod(&t1, &p->x, &x3, prime);
    rt_bn_mulmod(&y3, &lambda, &t1, prime);
    rt_bn_submod(&y3, &y3, &p->y, prime);
    r->x = x3; r->y = y3; r->infinity = 0;
}

static inline void rt_ec_mul(rt_ec_point *r, const rt_ec_point *p,
                             const rt_bn *k, const rt_bn *prime)
{
    rt_ec_point result, addend = *p;
    int i;
    rt_bn_zero(&result.x); rt_bn_zero(&result.y);
    result.infinity = 1;
    for (i = 0; i < 256; i++) {
        if ((k->v[i / 64] >> (i % 64)) & 1) {
            rt_ec_point t;
            rt_ec_add(&t, &result, &addend, prime);
            result = t;
        }
        {
            rt_ec_point t;
            rt_ec_add(&t, &addend, &addend, prime);
            addend = t;
        }
    }
    *r = result;
}

static inline int rt_ec_on_curve(const rt_ec_point *p, const rt_bn *prime)
{
    rt_bn lhs, rhs, t, b;
    if (p->infinity)
        return 0;
    if (rt_bn_cmp(&p->x, prime) >= 0 || rt_bn_cmp(&p->y, prime) >= 0)
        return 0;
    rt_bn_from_be(&b, rt_p256_b_be);
    rt_bn_mulmod(&lhs, &p->y, &p->y, prime);
    rt_bn_mulmod(&rhs, &p->x, &p->x, prime);
    rt_bn_mulmod(&rhs, &rhs, &p->x, prime); /* x^3 */
    {
        rt_bn three; rt_bn_zero(&three); three.v[0] = 3;
        rt_bn_mulmod(&t, &three, &p->x, prime);
    }
    rt_bn_submod(&rhs, &rhs, &t, prime);
    rt_bn_addmod(&rhs, &rhs, &b, prime);
    return rt_bn_cmp(&lhs, &rhs) == 0;
}

/* ---- SAE state ---- */
typedef struct {
    rt_ec_point pwe;
    rt_bn rand_scalar;      /* secret rand */
    rt_bn commit_scalar;
    rt_ec_point commit_element;
    rt_bn peer_scalar;
    rt_ec_point peer_element;
    int have_peer;
    uint8_t kck[32];
    uint8_t pmk[32];
    uint8_t pmkid[16];
    uint16_t send_confirm;
} rt_sae_state;

/* Hunting-and-Pecking PWE. addr1/addr2 are the two MAC addresses
 * (order irrelevant). Returns 0 on success. */
static inline int rt_sae_derive_pwe(rt_sae_state *sae,
                                    const uint8_t addr1[6],
                                    const uint8_t addr2[6],
                                    const char *password)
{
    rt_bn prime, b;
    uint8_t addrs[12];
    size_t pass_len = strlen(password);
    int counter;
    rt_bn_from_be(&prime, rt_p256_p_be);
    rt_bn_from_be(&b, rt_p256_b_be);
    if (memcmp(addr1, addr2, 6) > 0) {
        memcpy(addrs, addr1, 6);
        memcpy(addrs + 6, addr2, 6);
    } else {
        memcpy(addrs, addr2, 6);
        memcpy(addrs + 6, addr1, 6);
    }
    for (counter = 1; counter <= 200; counter++) {
        uint8_t msg[128], pwd_seed[32], pwd_value[32];
        rt_bn x, y_sqr, t, legendre, exp;
        if (pass_len + 1 > sizeof(msg))
            return -1;
        memcpy(msg, password, pass_len);
        msg[pass_len] = (uint8_t)counter;
        rt_hmac_sha256(addrs, 12, msg, pass_len + 1, pwd_seed);
        rt_kdf_sha256(pwd_seed, 32, "SAE Hunting and Pecking",
                      rt_p256_p_be, 32, pwd_value, 32);
        rt_bn_from_be(&x, pwd_value);
        if (rt_bn_cmp(&x, &prime) >= 0)
            continue;
        /* y^2 = x^3 - 3x + b */
        rt_bn_mulmod(&y_sqr, &x, &x, &prime);
        rt_bn_mulmod(&y_sqr, &y_sqr, &x, &prime);
        {
            rt_bn three; rt_bn_zero(&three); three.v[0] = 3;
            rt_bn_mulmod(&t, &three, &x, &prime);
        }
        rt_bn_submod(&y_sqr, &y_sqr, &t, &prime);
        rt_bn_addmod(&y_sqr, &y_sqr, &b, &prime);
        if (rt_bn_is_zero(&y_sqr))
            continue;
        /* Legendre symbol: y_sqr^((p-1)/2) == 1 ? */
        exp = prime;
        {
            rt_bn one; rt_bn_zero(&one); one.v[0] = 1;
            rt_bn_sub_raw(&exp, &one);
            /* divide by 2 */
            {
                int i;
                uint64_t carry = 0;
                for (i = 3; i >= 0; i--) {
                    uint64_t next = exp.v[i] & 1;
                    exp.v[i] = (exp.v[i] >> 1) | (carry << 63);
                    carry = next;
                }
            }
        }
        rt_bn_powmod(&legendre, &y_sqr, &exp, &prime);
        if (!(legendre.v[0] == 1 && !legendre.v[1] &&
              !legendre.v[2] && !legendre.v[3]))
            continue;
        /* y = y_sqr^((p+1)/4) since p = 3 mod 4 */
        exp = prime;
        {
            rt_bn one; rt_bn_zero(&one); one.v[0] = 1;
            unsigned __int128 carry = 1;
            int i;
            for (i = 0; i < 4; i++) {
                unsigned __int128 cur = (unsigned __int128)exp.v[i] + carry;
                exp.v[i] = (uint64_t)cur;
                carry = cur >> 64;
            }
            /* divide by 4 */
            {
                uint64_t c2 = 0;
                for (i = 3; i >= 0; i--) {
                    uint64_t next = exp.v[i] & 3;
                    exp.v[i] = (exp.v[i] >> 2) | (c2 << 62);
                    c2 = next;
                }
            }
            (void)one;
        }
        rt_bn_powmod(&sae->pwe.y, &y_sqr, &exp, &prime);
        sae->pwe.x = x;
        sae->pwe.infinity = 0;
        /* choose y with LSB == LSB(pwd-seed) */
        if ((int)(sae->pwe.y.v[0] & 1) != (pwd_seed[31] & 1)) {
            rt_bn neg;
            rt_bn_zero(&neg);
            rt_bn_submod(&sae->pwe.y, &neg, &sae->pwe.y, &prime);
        }
        return rt_ec_on_curve(&sae->pwe, &prime) ? 0 : -1;
    }
    return -1;
}

/* Generate commit from caller-supplied randomness (64 bytes:
 * rand || mask, each reduced mod (r-1) + 1). */
static inline int rt_sae_make_commit(rt_sae_state *sae,
                                     const uint8_t random64[64])
{
    rt_bn prime, order, mask, t;
    rt_bn_from_be(&prime, rt_p256_p_be);
    rt_bn_from_be(&order, rt_p256_r_be);
    rt_bn_from_be(&sae->rand_scalar, random64);
    rt_bn_from_be(&mask, random64 + 32);
    /* reduce into [1, r-1]: value mod (r-1) + 1, using mulmod by 1 */
    {
        rt_bn rm1 = order, one;
        rt_bn_zero(&one); one.v[0] = 1;
        rt_bn_sub_raw(&rm1, &one);
        rt_bn_mulmod(&sae->rand_scalar, &sae->rand_scalar, &one, &rm1);
        rt_bn_addmod(&sae->rand_scalar, &sae->rand_scalar, &one, &order);
        rt_bn_mulmod(&mask, &mask, &one, &rm1);
        rt_bn_addmod(&mask, &mask, &one, &order);
    }
    rt_bn_addmod(&sae->commit_scalar, &sae->rand_scalar, &mask, &order);
    if (rt_bn_is_zero(&sae->commit_scalar))
        return -1;
    rt_ec_mul(&sae->commit_element, &sae->pwe, &mask, &prime);
    if (sae->commit_element.infinity)
        return -1;
    /* element = -(mask * PWE) */
    rt_bn_zero(&t);
    rt_bn_submod(&sae->commit_element.y, &t,
                 &sae->commit_element.y, &prime);
    sae->send_confirm = 0;
    sae->have_peer = 0;
    return 0;
}

/* Process peer commit, derive KCK/PMK/PMKID. Returns 0 on success. */
static inline int rt_sae_process_commit(rt_sae_state *sae,
                                        const uint8_t peer_scalar_be[32],
                                        const uint8_t peer_elem_x_be[32],
                                        const uint8_t peer_elem_y_be[32])
{
    rt_bn prime, order, sum;
    rt_ec_point tmp;
    uint8_t k_x[32], keyseed[32], zero[32], val[32], keys[64];
    rt_bn_from_be(&prime, rt_p256_p_be);
    rt_bn_from_be(&order, rt_p256_r_be);
    rt_bn_from_be(&sae->peer_scalar, peer_scalar_be);
    rt_bn_from_be(&sae->peer_element.x, peer_elem_x_be);
    rt_bn_from_be(&sae->peer_element.y, peer_elem_y_be);
    sae->peer_element.infinity = 0;
    /* scalar must be in [2, r-1] per 802.11 (reject 0/1 and >= r) */
    if (rt_bn_cmp(&sae->peer_scalar, &order) >= 0 ||
        (sae->peer_scalar.v[0] < 2 && !sae->peer_scalar.v[1] &&
         !sae->peer_scalar.v[2] && !sae->peer_scalar.v[3]))
        return -1;
    if (!rt_ec_on_curve(&sae->peer_element, &prime))
        return -1;
    /* K = rand * (peer-element + peer-scalar * PWE) */
    rt_ec_mul(&tmp, &sae->pwe, &sae->peer_scalar, &prime);
    {
        rt_ec_point sum_pt;
        rt_ec_add(&sum_pt, &sae->peer_element, &tmp, &prime);
        if (sum_pt.infinity)
            return -1;
        rt_ec_mul(&tmp, &sum_pt, &sae->rand_scalar, &prime);
    }
    if (tmp.infinity)
        return -1;
    rt_bn_to_be(&tmp.x, k_x);
    memset(zero, 0, sizeof(zero));
    rt_hmac_sha256(zero, 32, k_x, 32, keyseed);
    rt_bn_addmod(&sum, &sae->commit_scalar, &sae->peer_scalar, &order);
    rt_bn_to_be(&sum, val);
    memcpy(sae->pmkid, val, 16);
    rt_kdf_sha256(keyseed, 32, "SAE KCK and PMK", val, 32, keys, 64);
    memcpy(sae->kck, keys, 32);
    memcpy(sae->pmk, keys + 32, 32);
    sae->have_peer = 1;
    return 0;
}

/* confirm hash for the given send-confirm counter value (the
 * 2-byte little-endian field as transmitted). own=1 builds our
 * confirm, own=0 builds the expected peer verifier. */
static inline void rt_sae_confirm(const rt_sae_state *sae, int own,
                                  uint16_t send_confirm,
                                  uint8_t out[32])
{
    uint8_t msg[2 + 32 + 64 + 32 + 64];
    size_t pos = 0;
    msg[pos++] = (uint8_t)send_confirm;
    msg[pos++] = (uint8_t)(send_confirm >> 8);
    if (own) {
        rt_bn_to_be(&sae->commit_scalar, msg + pos); pos += 32;
        rt_bn_to_be(&sae->commit_element.x, msg + pos); pos += 32;
        rt_bn_to_be(&sae->commit_element.y, msg + pos); pos += 32;
        rt_bn_to_be(&sae->peer_scalar, msg + pos); pos += 32;
        rt_bn_to_be(&sae->peer_element.x, msg + pos); pos += 32;
        rt_bn_to_be(&sae->peer_element.y, msg + pos); pos += 32;
    } else {
        rt_bn_to_be(&sae->peer_scalar, msg + pos); pos += 32;
        rt_bn_to_be(&sae->peer_element.x, msg + pos); pos += 32;
        rt_bn_to_be(&sae->peer_element.y, msg + pos); pos += 32;
        rt_bn_to_be(&sae->commit_scalar, msg + pos); pos += 32;
        rt_bn_to_be(&sae->commit_element.x, msg + pos); pos += 32;
        rt_bn_to_be(&sae->commit_element.y, msg + pos); pos += 32;
    }
    rt_hmac_sha256(sae->kck, 32, msg, pos, out);
}

#endif /* RT2870_SAE_H */
