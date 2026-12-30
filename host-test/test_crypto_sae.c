/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Host tests for usermode/crypto.h and usermode/sae.h against
 * published vectors (FIPS 180-4, FIPS 197, RFC 3394, RFC 4493,
 * IEEE 802.11 PBKDF2 example) and a two-party SAE simulation. */
#include <stdio.h>
#include <string.h>
#include "../usermode/crypto.h"
#include "../usermode/sae.h"

static int failures;
static void check(const char *name, int ok)
{
    printf("%s: %s\n", name, ok ? "ok" : "FAIL");
    if (!ok) failures++;
}
static int hexeq(const uint8_t *buf, const char *hex, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1 || buf[i] != v)
            return 0;
    }
    return 1;
}

int main(void)
{
    uint8_t out[64];

    rt_sha1("abc", 3, out);
    check("sha1 abc", hexeq(out,
        "a9993e364706816aba3e25717850c26c9cd0d89d", 20));
    rt_sha256("abc", 3, out);
    check("sha256 abc", hexeq(out,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        32));
    /* long message crossing block boundary */
    {
        static uint8_t big[100000];
        memset(big, 'a', sizeof(big));
        rt_sha256(big, sizeof(big), out);
        check("sha256 100k a", hexeq(out,
            "6d1cf22d7cc09b085dfc25ee1a1f3ae0265804c607bc2074ad253bcc82fd81ee",
            32));
        rt_sha1(big, sizeof(big), out);
        check("sha1 100k a", hexeq(out,
            "c4d4b30851182fc4eb8675494d42fd7f17e29c93", 20));
    }

    /* PBKDF2: IEEE 802.11 example password/SSID -> PMK */
    rt_pbkdf2_sha1((const uint8_t *)"password", 8,
                   (const uint8_t *)"IEEE", 4, 4096, out, 32);
    check("pbkdf2 pmk", hexeq(out,
        "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e",
        32));

    /* AES-128 FIPS-197 */
    {
        rt_aes_ctx ctx;
        uint8_t key[16], pt[16], ct[16], back[16];
        int i;
        for (i = 0; i < 16; i++) { key[i] = (uint8_t)i; pt[i] = (uint8_t)(i * 0x11); }
        rt_aes_key_expand(&ctx, key);
        rt_aes_encrypt_block(&ctx, pt, ct);
        check("aes enc", hexeq(ct, "69c4e0d86a7b0430d8cdb78070b4c55a", 16));
        rt_aes_decrypt_block(&ctx, ct, back);
        check("aes dec", memcmp(back, pt, 16) == 0);
    }

    /* AES key unwrap RFC 3394 test vector 1 (128-bit KEK, 128-bit key) */
    {
        uint8_t kek[16], wrapped[24], plain[16];
        int i, n;
        for (i = 0; i < 16; i++) kek[i] = (uint8_t)i;
        {
            static const uint8_t w[24] = {
                0x1f,0xa6,0x8b,0x0a,0x81,0x12,0xb4,0x47,
                0xae,0xf3,0x4b,0xd8,0xfb,0x5a,0x7b,0x82,
                0x9d,0x3e,0x86,0x23,0x71,0xd2,0xcf,0xe5
            };
            memcpy(wrapped, w, 24);
        }
        n = rt_aes_unwrap(kek, wrapped, 24, plain);
        check("aes unwrap", n == 16 &&
              hexeq(plain, "00112233445566778899aabbccddeeff", 16));
        wrapped[10] ^= 1;
        check("aes unwrap tamper", rt_aes_unwrap(kek, wrapped, 24,
                                                plain) == -1);
    }

    /* AES-CMAC RFC 4493 example 2 (16-byte message) */
    {
        uint8_t key[16], msg[16];
        int i;
        for (i = 0; i < 16; i++) key[i] = (uint8_t)(0x2b + i * 0); /* set below */
        {
            static const uint8_t k[16] = {
                0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c
            };
            static const uint8_t m[16] = {
                0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
                0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a
            };
            memcpy(key, k, 16);
            memcpy(msg, m, 16);
        }
        rt_aes_cmac(key, msg, 16, out);
        check("aes cmac", hexeq(out, "070a16b46b4d4144f79bdd9dd04a287c", 16));
        rt_aes_cmac(key, msg, 0, out);
        check("aes cmac empty",
              hexeq(out, "bb1d6929e95937287fa37d129b756746", 16));
    }

    /* CCMP round-trip + MIC tamper */
    {
        uint8_t key[16], nonce[13], aad[22], plain[40], cipher[40],
                back[40], mic[8], mic2[8];
        int i;
        for (i = 0; i < 16; i++) key[i] = (uint8_t)(i * 7 + 1);
        rt_ccmp_nonce(nonce, 0, (const uint8_t *)"\x00\x11\x22\x33\x44\x55",
                      0x1234);
        for (i = 0; i < 22; i++) aad[i] = (uint8_t)i;
        for (i = 0; i < 40; i++) plain[i] = (uint8_t)(255 - i);
        rt_ccmp_crypt(key, nonce, aad, sizeof(aad), plain, sizeof(plain),
                      cipher, mic, 1);
        rt_ccmp_crypt(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher),
                      back, mic2, 0);
        check("ccmp roundtrip", memcmp(back, plain, 40) == 0 &&
              memcmp(mic, mic2, 8) == 0);
        cipher[0] ^= 1;
        rt_ccmp_crypt(key, nonce, aad, sizeof(aad), cipher, sizeof(cipher),
                      back, mic2, 0);
        check("ccmp tamper mic", memcmp(mic, mic2, 8) != 0);
    }

    /* SAE two-party simulation */
    {
        rt_sae_state a, b;
        static const uint8_t mac_a[6] = {0x00,0x1d,0x73,0x6a,0xec,0x9e};
        static const uint8_t mac_b[6] = {0x20,0x2b,0x20,0x12,0xa1,0xf9};
        uint8_t rnd_a[64], rnd_b[64], scalar[32], ex[32], ey[32];
        uint8_t conf_a[32], conf_b_expected[32];
        int i;
        for (i = 0; i < 64; i++) {
            rnd_a[i] = (uint8_t)(i * 13 + 7);
            rnd_b[i] = (uint8_t)(i * 29 + 3);
        }
        check("sae pwe a", rt_sae_derive_pwe(&a, mac_a, mac_b,
                                             "correct horse") == 0);
        check("sae pwe b", rt_sae_derive_pwe(&b, mac_b, mac_a,
                                             "correct horse") == 0);
        check("sae pwe same", rt_bn_cmp(&a.pwe.x, &b.pwe.x) == 0 &&
              rt_bn_cmp(&a.pwe.y, &b.pwe.y) == 0);
        check("sae commit a", rt_sae_make_commit(&a, rnd_a) == 0);
        check("sae commit b", rt_sae_make_commit(&b, rnd_b) == 0);
        rt_bn_to_be(&b.commit_scalar, scalar);
        rt_bn_to_be(&b.commit_element.x, ex);
        rt_bn_to_be(&b.commit_element.y, ey);
        check("sae process a", rt_sae_process_commit(&a, scalar, ex, ey) == 0);
        rt_bn_to_be(&a.commit_scalar, scalar);
        rt_bn_to_be(&a.commit_element.x, ex);
        rt_bn_to_be(&a.commit_element.y, ey);
        check("sae process b", rt_sae_process_commit(&b, scalar, ex, ey) == 0);
        check("sae pmk same", memcmp(a.pmk, b.pmk, 32) == 0);
        check("sae kck same", memcmp(a.kck, b.kck, 32) == 0);
        check("sae pmkid same", memcmp(a.pmkid, b.pmkid, 16) == 0);
        rt_sae_confirm(&a, 1, 1, conf_a);
        rt_sae_confirm(&b, 0, 1, conf_b_expected);
        check("sae confirm verify", memcmp(conf_a, conf_b_expected, 32) == 0);
        /* wrong password must not agree */
        {
            rt_sae_state c;
            check("sae pwe wrong pw",
                  rt_sae_derive_pwe(&c, mac_a, mac_b, "wrong") == 0);
            check("sae pwe differs", rt_bn_cmp(&c.pwe.x, &a.pwe.x) != 0);
        }
    }

    printf(failures ? "FAILURES: %d\n" : "all ok\n", failures);
    return failures ? 1 : 0;
}
