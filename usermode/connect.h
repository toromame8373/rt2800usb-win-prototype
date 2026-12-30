/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Station-mode connection for the RT2870 WinUSB prototype:
 * open-system auth (WPA2-PSK / open), SAE auth (WPA3, group 19,
 * Hunting-and-Pecking), association, 4-way handshake (software
 * MIC/KDE handling), group key handshake, software CCMP data
 * path, PMF (BIP verification for group robust frames, SA Query,
 * protected deauth), DHCP client, ARP/ICMP/DNS reachability
 * checks, and a hold loop (ARP/ICMP replies, rekey, SA Query,
 * deauth detection). Included by rt2870_usermode.c after the
 * scan code; uses its dev_t / register / LED helpers.
 *
 * Data frames are encrypted/decrypted in software (WCID 0xff,
 * no hardware key), so the MAC just moves bytes; this is the
 * same arrangement Linux uses with software crypto on rt2800.
 */
#ifndef RT2870_CONNECT_H
#define RT2870_CONNECT_H

#include <bcrypt.h>
#include "crypto.h"
#include "sae.h"

#ifndef BCRYPT_USE_SYSTEM_PREFERRED_RNG
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002
#endif

static volatile LONG g_connect_stop;

static int fill_random(uint8_t *buf, size_t len)
{
    if (BCryptGenRandom(NULL, buf, (ULONG)len,
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        return 0;
    /* Fallback: rand_s + tick mixing. Logged once by caller use. */
    {
        size_t i;
        unsigned int seed = (unsigned int)GetTickCount() ^
                            (unsigned int)GetCurrentProcessId();
        fprintf(stderr, "[diag] BCryptGenRandom failed; using "
                        "fallback RNG (not for production)\n");
        for (i = 0; i < len; i++) {
            seed = seed * 1103515245u + 12345u;
            buf[i] = (uint8_t)(seed >> 16);
        }
    }
    return 0;
}

typedef struct {
    dev_t *dev;
    rt2870_bss_entry bss;
    char ssid[33];
    char password[128];
    int akm;            /* 0=open, 2=WPA2-PSK, 8=WPA3-SAE */
    int pmf;            /* 0=off, 1=capable, 2=required */
    uint16_t aid;
    uint16_t seq;
    uint8_t pmk[32];
    uint8_t kck[16], kek[16], tk[16];
    int have_ptk;
    uint8_t gtk[32];
    size_t gtk_len;
    int gtk_keyid;
    int have_gtk;
    uint8_t igtk[16];
    int igtk_keyid;
    int have_igtk;
    uint64_t pn_tx;
    uint64_t pn_rx_tk;
    uint64_t pn_rx_gtk;
    uint64_t ipn_rx;
    uint8_t anonce[32], snonce[32];
    uint64_t replay;
    rt_sae_state sae;
    /* IP config */
    uint32_t ip, mask, gateway, dns; /* host byte order */
    uint8_t gateway_mac[6];
    int have_gateway_mac;
    uint32_t dhcp_xid;
    int dhcp_state;     /* 0=discover sent, 1=request sent, 2=bound */
    uint32_t dhcp_offer_ip, dhcp_server_ip;
    DWORD last_frame_tick;
    DWORD last_beacon_tick;
    int deauthed;
    int ping_gw_sent, ping_gw_got;
    uint16_t ping_id, ping_seq;
    int dns_sent, dns_got;
    uint16_t dns_id;
    uint8_t last_rx_sa[6];
} conn_t;

static conn_t g_conn;

static void mac_str(const uint8_t mac[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}
static void ip_str(uint32_t ip, char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u",
             (ip >> 24) & 0xff, (ip >> 16) & 0xff,
             (ip >> 8) & 0xff, ip & 0xff);
}

/* ---------- TX framing ---------- */

/* Wrap an 802.11 frame for bulk-OUT. OFDM 6 Mbit/s (PHYMODE=1,
 * MCS=0) for management/EAPOL/data: robust and in every AP's
 * basic rate set. ACK requested for unicast. WCID 0xff = no
 * hardware station/key (software crypto). */
static int tx_frame(dev_t *dev, const uint8_t *frame, size_t frame_len,
                    int ack)
{
    static uint8_t pkt[4096];
    size_t body = 4 + 16 + frame_len;
    size_t padded = (body + 3) & ~(size_t)3;
    size_t total = padded + 4;
    ULONG sent = 0;
    uint32_t txinfo, txwi0, txwi1;
    if (!dev->bulk_out || total > sizeof(pkt) || frame_len > 0x0fff)
        return -1;
    memset(pkt, 0, total);
    txinfo = (uint32_t)(padded - 4) | 0x01000000u | (2u << 25);
    rt2870_put_le32(pkt, txinfo);
    txwi0 = (1u << 30); /* PHYMODE=OFDM, MCS=0 */
    rt2870_put_le32(pkt + 4, txwi0);
    txwi1 = (ack ? 0x00000001u : 0) | 0x00000002u /* NSEQ */ |
            (0xffu << 8) | ((uint32_t)frame_len << 16) | (1u << 30);
    rt2870_put_le32(pkt + 8, txwi1);
    memcpy(pkt + 20, frame, frame_len);
    if (!WinUsb_WritePipe(dev->usb, dev->bulk_out, pkt,
                          (ULONG)total, &sent, NULL)) {
        print_winerr("[diag] tx WinUsb_WritePipe");
        return -1;
    }
    return sent == total ? 0 : -1;
}

static size_t build_mgmt_hdr(uint8_t *buf, uint8_t subtype,
                             const uint8_t da[6], const uint8_t sa[6],
                             const uint8_t bssid[6], int protected_bit)
{
    memset(buf, 0, 24);
    buf[0] = (uint8_t)(subtype << 4);
    buf[1] = protected_bit ? 0x40 : 0x00;
    memcpy(buf + 4, da, 6);
    memcpy(buf + 10, sa, 6);
    memcpy(buf + 16, bssid, 6);
    return 24;
}

/* ---------- CCMP data/mgmt protection (software) ---------- */

/* AAD per 802.11: FC (retry/pwr-mgmt/more-data masked, protected
 * set), A1, A2, A3, SC (sequence masked, fragment kept). */
static size_t ccmp_aad(const uint8_t *frame, uint8_t *aad)
{
    aad[0] = (uint8_t)(frame[0] & 0x8f);
    aad[1] = (uint8_t)((frame[1] & 0xc7) | 0x40);
    memcpy(aad + 2, frame + 4, 18);
    aad[20] = (uint8_t)(frame[22] & 0x0f);
    aad[21] = 0;
    return 22;
}

/* Encrypt frame body in place style: out = hdr || CCMP hdr(8) ||
 * ciphertext || MIC(8). hdr_len 24 (no QoS/HT). */
static size_t ccmp_encrypt_frame(conn_t *c, const uint8_t *frame,
                                 size_t frame_len, const uint8_t key[16],
                                 int keyid, uint8_t *out)
{
    uint8_t aad[22], nonce[13], mic[8];
    size_t aad_len, body_len = frame_len - 24;
    uint64_t pn = ++c->pn_tx;
    memcpy(out, frame, 24);
    out[1] |= 0x40; /* Protected */
    /* CCMP header: PN0,PN1,reserved,ExtIV|KeyID,PN2..PN5 */
    out[24] = (uint8_t)pn;
    out[25] = (uint8_t)(pn >> 8);
    out[26] = 0;
    out[27] = (uint8_t)(0x20 | (keyid << 6));
    out[28] = (uint8_t)(pn >> 16);
    out[29] = (uint8_t)(pn >> 24);
    out[30] = (uint8_t)(pn >> 32);
    out[31] = (uint8_t)(pn >> 40);
    aad_len = ccmp_aad(out, aad);
    rt_ccmp_nonce(nonce, 0, out + 10, pn);
    rt_ccmp_crypt(key, nonce, aad, aad_len, frame + 24, body_len,
                  out + 32, mic, 1);
    memcpy(out + 32 + body_len, mic, 8);
    return 32 + body_len + 8;
}

/* Decrypt protected frame; out receives hdr || plaintext.
 * Returns plaintext frame length or -1. pn_out/keyid_out set. */
static int ccmp_decrypt_frame(const uint8_t *frame, size_t frame_len,
                              const uint8_t key[16], uint8_t *out,
                              uint64_t *pn_out, int *keyid_out)
{
    uint8_t aad[22], nonce[13], mic[8];
    size_t aad_len, body_len;
    uint64_t pn;
    if (frame_len < 24 + 8 + 8)
        return -1;
    if (!(frame[27] & 0x20))
        return -1; /* ExtIV not set: not CCMP */
    pn = (uint64_t)frame[24] | ((uint64_t)frame[25] << 8) |
         ((uint64_t)frame[28] << 16) | ((uint64_t)frame[29] << 24) |
         ((uint64_t)frame[30] << 32) | ((uint64_t)frame[31] << 40);
    *pn_out = pn;
    *keyid_out = (frame[27] >> 6) & 3;
    body_len = frame_len - 24 - 8 - 8;
    memcpy(out, frame, 24);
    aad_len = ccmp_aad(frame, aad);
    rt_ccmp_nonce(nonce, 0, frame + 10, pn);
    rt_ccmp_crypt(key, nonce, aad, aad_len, frame + 32, body_len,
                  out + 24, mic, 0);
    if (memcmp(mic, frame + 32 + body_len, 8) != 0)
        return -1;
    return (int)(24 + body_len);
}

/* BIP verification for group-addressed robust management frames.
 * MMIE: element 76, len 18: keyid(2 LE) IPN(6) MIC(8). MIC =
 * AES-CMAC(IGTK, AAD || body-with-MIC-zeroed) truncated to 8,
 * AAD = FC || A1 || A2 || A3. */
static int bip_verify(conn_t *c, const uint8_t *frame, size_t len)
{
    static uint8_t buf[2048];
    uint8_t mic[16];
    size_t pos;
    uint64_t ipn;
    int i;
    if (!c->have_igtk || len > sizeof(buf) - 20)
        return -1;
    /* find MMIE at end of body */
    pos = 24;
    while (pos + 2 <= len) {
        uint8_t id = frame[pos], elen = frame[pos + 1];
        if (pos + 2 + elen > len)
            return -1;
        if (id == 76 && elen == 18) {
            const uint8_t *mmie = frame + pos + 2;
            int keyid = mmie[0] | (mmie[1] << 8);
            if (keyid != c->igtk_keyid)
                return -1;
            ipn = 0;
            for (i = 0; i < 6; i++)
                ipn |= (uint64_t)mmie[2 + i] << (8 * i);
            if (ipn <= c->ipn_rx && c->ipn_rx != 0)
                return -1; /* replay */
            buf[0] = frame[0];
            buf[1] = (uint8_t)(frame[1] & 0xc7); /* FC, retry/pwr/more=0 */
            memcpy(buf + 2, frame + 4, 18);   /* A1 A2 A3 */
            memcpy(buf + 20, frame + 24, len - 24);
            memset(buf + 20 + (pos - 24) + 2 + 8, 0, 8); /* MIC=0 */
            rt_aes_cmac(c->igtk, buf, 20 + (len - 24), mic);
            if (memcmp(mic, mmie + 8, 8) != 0)
                return -1;
            c->ipn_rx = ipn;
            return 0;
        }
        pos += 2 + elen;
    }
    return -1;
}

/* ---------- RSN IE ---------- */
static size_t build_rsn_ie(conn_t *c, uint8_t *out)
{
    size_t pos = 0;
    uint16_t caps = 0;
    out[pos++] = 48;
    out[pos++] = 0; /* length patched later */
    out[pos++] = 1; out[pos++] = 0;                 /* version */
    out[pos++] = 0; out[pos++] = 0x0f; out[pos++] = 0xac;
    out[pos++] = 4;                                 /* group CCMP */
    out[pos++] = 1; out[pos++] = 0;                 /* pairwise count */
    out[pos++] = 0; out[pos++] = 0x0f; out[pos++] = 0xac;
    out[pos++] = 4;                                 /* CCMP */
    out[pos++] = 1; out[pos++] = 0;                 /* AKM count */
    out[pos++] = 0; out[pos++] = 0x0f; out[pos++] = 0xac;
    out[pos++] = (uint8_t)c->akm;
    if (c->pmf >= 1) caps |= 0x0080;                /* MFPC */
    if (c->pmf >= 2) caps |= 0x0040;                /* MFPR */
    out[pos++] = (uint8_t)caps;
    out[pos++] = (uint8_t)(caps >> 8);
    if (c->pmf >= 1) {
        out[pos++] = 0; out[pos++] = 0;             /* PMKID count */
        out[pos++] = 0; out[pos++] = 0x0f; out[pos++] = 0xac;
        out[pos++] = 6;                             /* BIP */
    }
    out[1] = (uint8_t)(pos - 2);
    return pos;
}

/* ---------- RX dispatch ---------- */

/* Forward declarations for handlers defined below. */
static void handle_eapol(conn_t *c, const uint8_t *data, size_t len);
static void handle_ip_packet(conn_t *c, const uint8_t *ip, size_t len);
static void handle_arp_packet(conn_t *c, const uint8_t *arp, size_t len);
static int send_data_eth(conn_t *c, const uint8_t dst[6],
                         uint16_t ethertype, const uint8_t *payload,
                         size_t payload_len);
static void send_deauth(conn_t *c, uint16_t reason);

/* Events collected during a wait window. */
typedef struct {
    int auth_status;        /* -1 none, else status code */
    int auth_seq;
    int sae_commit;         /* peer commit received+processed */
    int sae_confirm_ok;
    uint8_t sae_token[64];
    size_t sae_token_len;
    int assoc_status;       /* -1 none */
    int eapol_msg;          /* last 4-way/group message handled */
} conn_events;

static conn_events g_ev;

static void handle_mgmt(conn_t *c, const uint8_t *frame, size_t len)
{
    uint8_t subtype = (frame[0] >> 4) & 0x0f;
    const uint8_t *body = frame + 24;
    size_t body_len = len - 24;
    int from_ap = memcmp(frame + 16, c->bss.bssid, 6) == 0;
    int to_us = memcmp(frame + 4, c->dev->mac, 6) == 0;
    int broadcast = (frame[4] & 1) != 0;

    if (subtype == 8 || subtype == 5) { /* beacon/probe resp */
        if (from_ap)
            c->last_beacon_tick = GetTickCount();
        return;
    }
    if (!from_ap)
        return;

    if (subtype == 11 && to_us && body_len >= 6) { /* authentication */
        uint16_t alg = body[0] | (body[1] << 8);
        uint16_t seq = body[2] | (body[3] << 8);
        uint16_t status = body[4] | (body[5] << 8);
        printf("[conn] auth resp alg=%u seq=%u status=%u\n",
               alg, seq, status);
        g_ev.auth_status = status;
        g_ev.auth_seq = seq;
        if (alg == 3 && seq == 1) {
            if (status == 76 && body_len > 8) {
                /* anti-clogging token: after group id */
                size_t tlen = body_len - 8;
                if (tlen > sizeof(g_ev.sae_token))
                    tlen = sizeof(g_ev.sae_token);
                memcpy(g_ev.sae_token, body + 8, tlen);
                g_ev.sae_token_len = tlen;
                printf("[conn] SAE anti-clogging token %zu bytes\n", tlen);
            } else if (status == 0 && body_len >= 6 + 2 + 32 + 64) {
                const uint8_t *p = body + 6;
                uint16_t group = p[0] | (p[1] << 8);
                if (group != 19) {
                    printf("[conn] SAE peer group %u unsupported\n", group);
                    return;
                }
                if (rt_sae_process_commit(&c->sae, p + 2, p + 34,
                                          p + 66) == 0) {
                    printf("[conn] SAE peer commit ok, PMK derived\n");
                    memcpy(c->pmk, c->sae.pmk, 32);
                    g_ev.sae_commit = 1;
                } else {
                    printf("[conn] SAE peer commit invalid\n");
                    g_ev.auth_status = 1;
                }
            }
        } else if (alg == 3 && seq == 2 && status == 0 &&
                   body_len >= 6 + 2 + 32) {
            uint16_t sc = body[6] | (body[7] << 8);
            uint8_t expect[32];
            rt_sae_confirm(&c->sae, 0, sc, expect);
            if (memcmp(expect, body + 8, 32) == 0) {
                printf("[conn] SAE confirm verified\n");
                g_ev.sae_confirm_ok = 1;
            } else {
                printf("[conn] SAE confirm MIC mismatch\n");
                g_ev.auth_status = 1;
            }
        }
        return;
    }

    if ((subtype == 1 || subtype == 3) && to_us && body_len >= 6) {
        uint16_t status = body[2] | (body[3] << 8);
        uint16_t aid = body[4] | (body[5] << 8);
        printf("[conn] assoc resp status=%u aid=%u\n", status,
               aid & 0x3fff);
        g_ev.assoc_status = status;
        if (status == 0)
            c->aid = aid & 0x3fff;
        return;
    }

    if (subtype == 12 || subtype == 10) { /* deauth / disassoc */
        uint16_t reason = body_len >= 2 ? (body[0] | (body[1] << 8)) : 0;
        if (broadcast && c->pmf >= 1) {
            if (bip_verify(c, frame, len) != 0) {
                printf("[conn] broadcast %s reason=%u: BIP verify "
                       "failed, ignoring\n",
                       subtype == 12 ? "deauth" : "disassoc", reason);
                return;
            }
            printf("[conn] broadcast %s reason=%u (BIP ok)\n",
                   subtype == 12 ? "deauth" : "disassoc", reason);
        } else if (to_us) {
            printf("[conn] %s reason=%u\n",
                   subtype == 12 ? "deauth" : "disassoc", reason);
        } else {
            return;
        }
        c->deauthed = 1;
        return;
    }

    if (subtype == 13 && to_us) { /* action: SA Query */
        /* body: category(1) action(1) trans-id(2) ... SA Query
         * category=8? Robust mgmt: category 8 = SA Query? Actually
         * category 8 is "Protected Dual of Public Action"? SA Query
         * uses category 8? IEEE: SA Query category = 8? No:
         * 0 spectrum,1 QoS,2 DLS,3 BA,4 public,5 RM,6 FT,7 HT,
         * 8 SA Query, 9 protected dual... yes 8. action 0=req 1=resp */
        static uint8_t plain[2048];
        const uint8_t *f = frame;
        size_t flen = len;
        if (frame[1] & 0x40) {
            uint64_t pn; int keyid, n;
            if (!c->have_ptk)
                return;
            n = ccmp_decrypt_frame(frame, len, c->tk, plain, &pn, &keyid);
            if (n < 0) {
                printf("[conn] action frame decrypt failed\n");
                return;
            }
            if (pn <= c->pn_rx_tk && c->pn_rx_tk != 0)
                return;
            c->pn_rx_tk = pn;
            f = plain;
            flen = (size_t)n;
        }
        if (flen >= 24 + 4 && f[24] == 8 && f[25] == 0) {
            uint8_t resp[64], enc[128];
            size_t pos = build_mgmt_hdr(resp, 13, c->bss.bssid,
                                        c->dev->mac, c->bss.bssid, 0);
            resp[pos++] = 8;
            resp[pos++] = 1; /* SA Query response */
            resp[pos++] = f[26];
            resp[pos++] = f[27];
            printf("[conn] SA Query request -> response\n");
            if (c->pmf >= 1 && c->have_ptk) {
                size_t elen = ccmp_encrypt_frame(c, resp, pos, c->tk,
                                                 0, enc);
                tx_frame(c->dev, enc, elen, 1);
            } else {
                tx_frame(c->dev, resp, pos, 1);
            }
        }
        return;
    }
}

static void handle_data(conn_t *c, const uint8_t *frame, size_t len)
{
    static uint8_t plain[4096];
    const uint8_t *f = frame;
    size_t flen = len;
    int to_ds = frame[1] & 0x01;
    int from_ds = frame[1] & 0x02;
    int protected_bit = frame[1] & 0x40;
    const uint8_t *payload;
    size_t payload_len;
    uint16_t ethertype;

    if (!from_ds || to_ds)
        return;
    if (memcmp(frame + 10, c->bss.bssid, 6) != 0)
        return; /* A2 must be our AP */
    memcpy(c->last_rx_sa, frame + 16, 6); /* A3 = original SA */
    c->last_frame_tick = GetTickCount();

    if (protected_bit) {
        uint64_t pn; int keyid, n;
        int multicast = (frame[4] & 1) != 0;
        const uint8_t *key;
        if (multicast) {
            if (!c->have_gtk)
                return;
            key = c->gtk;
        } else {
            if (!c->have_ptk)
                return;
            key = c->tk;
        }
        n = ccmp_decrypt_frame(frame, len, key, plain, &pn, &keyid);
        if (n < 0) {
            printf("[diag] data decrypt/MIC failed (mc=%d keyid=%d)\n",
                   multicast, keyid);
            return;
        }
        if (multicast) {
            if (keyid != c->gtk_keyid) {
                printf("[diag] GTK keyid %d != installed %d\n",
                       keyid, c->gtk_keyid);
                return;
            }
            if (pn <= c->pn_rx_gtk && c->pn_rx_gtk != 0)
                return;
            c->pn_rx_gtk = pn;
        } else {
            if (pn <= c->pn_rx_tk && c->pn_rx_tk != 0)
                return;
            c->pn_rx_tk = pn;
        }
        f = plain;
        flen = (size_t)n;
    }
    if (flen < 24 + 8)
        return;
    /* LLC/SNAP: AA AA 03 00 00 00 ethertype */
    payload = f + 24;
    payload_len = flen - 24;
    if (payload_len < 8 || payload[0] != 0xaa || payload[1] != 0xaa ||
        payload[2] != 0x03)
        return;
    ethertype = (uint16_t)((payload[6] << 8) | payload[7]);
    payload += 8;
    payload_len -= 8;
    if (ethertype == 0x888e)
        handle_eapol(c, payload, payload_len);
    else if (ethertype == 0x0800)
        handle_ip_packet(c, payload, payload_len);
    else if (ethertype == 0x0806)
        handle_arp_packet(c, payload, payload_len);
}

/* Poll RX for up to timeout_ms, dispatching frames. Returns when
 * timeout expires or stop flag set. */
static void rx_poll(conn_t *c, int timeout_ms)
{
    static uint8_t buf[65536];
    DWORD start = GetTickCount();
    while ((int)(GetTickCount() - start) < timeout_ms) {
        ULONG got = 0;
        if (g_connect_stop)
            return;
        if (WinUsb_ReadPipe(c->dev->usb, c->dev->bulk_in, buf,
                            sizeof(buf), &got, NULL)) {
            size_t off = 0;
            if (!got)
                continue;
            while (off < got) {
                rt2870_rx_frame rf;
                if (rt2870_parse_rx_packet(buf + off, got - off,
                                           &rf) != 0)
                    break;
                if (rf.frame_len >= 24) {
                    uint8_t type = (rf.frame[0] >> 2) & 3;
                    if (type == 0)
                        handle_mgmt(c, rf.frame, rf.frame_len);
                    else if (type == 2)
                        handle_data(c, rf.frame, rf.frame_len);
                }
                if (!rf.consumed)
                    break;
                off += rf.consumed;
            }
        } else if (GetLastError() == ERROR_SEM_TIMEOUT) {
            /* bulk IN timeout is 120 ms; loop until deadline */
            if (timeout_ms <= 120)
                return;
        } else {
            print_winerr("[diag] rx WinUsb_ReadPipe");
            Sleep(50);
            return;
        }
    }
}

/* Wait until predicate via event flags; caller checks g_ev. */
static int wait_for(conn_t *c, int timeout_ms,
                    int (*done)(conn_t *))
{
    DWORD start = GetTickCount();
    while ((int)(GetTickCount() - start) < timeout_ms) {
        if (done(c))
            return 1;
        if (g_connect_stop || c->deauthed)
            return 0;
        rx_poll(c, 120);
    }
    return done(c);
}

/* ---------- data TX (Ethernet payload over 802.11) ---------- */

static int send_data_eth(conn_t *c, const uint8_t dst[6],
                         uint16_t ethertype, const uint8_t *payload,
                         size_t payload_len)
{
    static uint8_t frame[2048], enc[2048];
    size_t pos = 0;
    int broadcast = (dst[0] & 1) != 0;
    if (24 + 8 + payload_len > sizeof(frame))
        return -1;
    memset(frame, 0, 24);
    frame[0] = 0x08; /* data */
    frame[1] = 0x01; /* ToDS */
    memcpy(frame + 4, c->bss.bssid, 6);  /* A1 = BSSID */
    memcpy(frame + 10, c->dev->mac, 6);  /* A2 = SA */
    memcpy(frame + 16, dst, 6);          /* A3 = DA */
    pos = 24;
    frame[pos++] = 0xaa; frame[pos++] = 0xaa; frame[pos++] = 0x03;
    frame[pos++] = 0; frame[pos++] = 0; frame[pos++] = 0;
    frame[pos++] = (uint8_t)(ethertype >> 8);
    frame[pos++] = (uint8_t)ethertype;
    memcpy(frame + pos, payload, payload_len);
    pos += payload_len;
    if (c->have_ptk && ethertype != 0x888e) {
        size_t elen = ccmp_encrypt_frame(c, frame, pos, c->tk, 0, enc);
        return tx_frame(c->dev, enc, elen, !broadcast);
    }
    return tx_frame(c->dev, frame, pos, !broadcast);
}

/* ---------- EAPOL-Key / 4-way handshake ---------- */

/* EAPOL-Key frame layout (after 802.1X header 4 bytes):
 * desc type(1) key info(2 BE) key len(2) replay(8) nonce(32)
 * iv(16) rsc(8) id(8) mic(16) key data len(2) key data... */
#define EAPOL_HDR 4
#define EK_DESC 4
#define EK_INFO 5
#define EK_LEN 7
#define EK_REPLAY 9
#define EK_NONCE 17
#define EK_MIC 81
#define EK_KDLEN 97
#define EK_KDATA 99

static uint16_t get_be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}
static void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static uint64_t get_be64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static void put_be64(uint8_t *p, uint64_t v)
{
    int i;
    for (i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

static void eapol_mic(conn_t *c, uint8_t *frame, size_t len)
{
    memset(frame + EK_MIC, 0, 16);
    if (c->akm == 8) {
        uint8_t mac[16];
        rt_aes_cmac(c->kck, frame, len, mac);
        memcpy(frame + EK_MIC, mac, 16);
    } else {
        uint8_t mac[20];
        rt_hmac_sha1(c->kck, 16, frame, len, mac);
        memcpy(frame + EK_MIC, mac, 16);
    }
}

static int eapol_mic_verify(conn_t *c, const uint8_t *frame, size_t len)
{
    static uint8_t copy[2048];
    uint8_t expect[16];
    if (len > sizeof(copy))
        return -1;
    memcpy(copy, frame, len);
    memcpy(expect, frame + EK_MIC, 16);
    eapol_mic(c, copy, len);
    return memcmp(expect, copy + EK_MIC, 16) == 0 ? 0 : -1;
}

static void derive_ptk(conn_t *c)
{
    uint8_t context[76];
    uint8_t ptk[48];
    const uint8_t *mac_lo, *mac_hi, *nonce_lo, *nonce_hi;
    if (memcmp(c->dev->mac, c->bss.bssid, 6) < 0) {
        mac_lo = c->dev->mac; mac_hi = c->bss.bssid;
    } else {
        mac_lo = c->bss.bssid; mac_hi = c->dev->mac;
    }
    if (memcmp(c->snonce, c->anonce, 32) < 0) {
        nonce_lo = c->snonce; nonce_hi = c->anonce;
    } else {
        nonce_lo = c->anonce; nonce_hi = c->snonce;
    }
    memcpy(context, mac_lo, 6);
    memcpy(context + 6, mac_hi, 6);
    memcpy(context + 12, nonce_lo, 32);
    memcpy(context + 44, nonce_hi, 32);
    if (c->akm == 8) {
        rt_kdf_sha256(c->pmk, 32, "Pairwise key expansion",
                      context, sizeof(context), ptk, sizeof(ptk));
    } else {
        rt_prf_sha1(c->pmk, 32, "Pairwise key expansion",
                    context, sizeof(context), ptk, sizeof(ptk));
    }
    memcpy(c->kck, ptk, 16);
    memcpy(c->kek, ptk + 16, 16);
    memcpy(c->tk, ptk + 32, 16);
}

static int send_eapol_key(conn_t *c, uint16_t key_info,
                          const uint8_t *key_data, size_t key_data_len,
                          int with_mic)
{
    uint8_t frame[1024];
    size_t len = EK_KDATA + key_data_len;
    memset(frame, 0, len);
    frame[0] = 2; /* 802.1X version */
    frame[1] = 3; /* EAPOL-Key */
    put_be16(frame + 2, (uint16_t)(len - 4));
    frame[EK_DESC] = 2; /* RSN key descriptor */
    put_be16(frame + EK_INFO, key_info);
    put_be16(frame + EK_LEN, 16);
    put_be64(frame + EK_REPLAY, c->replay);
    if (key_info & (1 << 3)) /* pairwise msg2 carries SNonce */
        memcpy(frame + EK_NONCE, c->snonce, 32);
    put_be16(frame + EK_KDLEN, (uint16_t)key_data_len);
    if (key_data_len)
        memcpy(frame + EK_KDATA, key_data, key_data_len);
    if (with_mic)
        eapol_mic(c, frame, len);
    return send_data_eth(c, c->bss.bssid, 0x888e, frame, len);
}

/* Parse KDEs from decrypted key data: GTK / IGTK / MAC. */
static void parse_key_data(conn_t *c, const uint8_t *kd, size_t len)
{
    size_t pos = 0;
    while (pos + 2 <= len) {
        uint8_t id = kd[pos], elen = kd[pos + 1];
        const uint8_t *ie = kd + pos + 2;
        if (pos + 2 + elen > len)
            break;
        if (id == 0xdd && elen >= 4 && ie[0] == 0 && ie[1] == 0x0f &&
            ie[2] == 0xac) {
            if (ie[3] == 1 && elen >= 6) { /* GTK KDE */
                size_t gtk_len = elen - 6;
                if (gtk_len > sizeof(c->gtk)) gtk_len = sizeof(c->gtk);
                c->gtk_keyid = ie[4] & 3;
                memcpy(c->gtk, ie + 6, gtk_len);
                c->gtk_len = gtk_len;
                c->have_gtk = 1;
                c->pn_rx_gtk = 0;
                printf("[conn] GTK installed keyid=%d len=%zu\n",
                       c->gtk_keyid, gtk_len);
            } else if (ie[3] == 6 && elen >= 4 + 2 + 6 + 16) {
                /* IGTK KDE: keyid(2 LE) IPN(6) IGTK(16) */
                int i;
                c->igtk_keyid = ie[4] | (ie[5] << 8);
                c->ipn_rx = 0;
                for (i = 0; i < 6; i++)
                    c->ipn_rx |= (uint64_t)ie[6 + i] << (8 * i);
                memcpy(c->igtk, ie + 12, 16);
                c->have_igtk = 1;
                printf("[conn] IGTK installed keyid=%d ipn=%llu\n",
                       c->igtk_keyid,
                       (unsigned long long)c->ipn_rx);
            }
        }
        pos += 2 + elen;
    }
}

static void handle_eapol(conn_t *c, const uint8_t *data, size_t len)
{
    uint16_t key_info, kd_len;
    uint64_t replay;
    int ack, mic, install, secure, encrypted, pairwise;
    if (len < EK_KDATA || data[1] != 3)
        return;
    key_info = get_be16(data + EK_INFO);
    kd_len = get_be16(data + EK_KDLEN);
    replay = get_be64(data + EK_REPLAY);
    ack = (key_info >> 7) & 1;
    mic = (key_info >> 8) & 1;
    install = (key_info >> 6) & 1;
    secure = (key_info >> 9) & 1;
    encrypted = (key_info >> 12) & 1;
    pairwise = (key_info >> 3) & 1;
    printf("[conn] EAPOL-Key info=0x%04x ack=%d mic=%d install=%d "
           "secure=%d enc=%d pairwise=%d replay=%llu kd=%u\n",
           key_info, ack, mic, install, secure, encrypted, pairwise,
           (unsigned long long)replay, kd_len);
    if (!ack)
        return;

    if (pairwise && !mic) {
        /* Message 1: ANonce -> derive PTK, send message 2 */
        uint8_t rsn[64];
        size_t rsn_len;
        uint16_t info;
        memcpy(c->anonce, data + EK_NONCE, 32);
        c->replay = replay;
        fill_random(c->snonce, 32);
        derive_ptk(c);
        rsn_len = build_rsn_ie(c, rsn);
        info = (uint16_t)((c->akm == 8 ? 3 : 2) | (1 << 3) |
                          (1 << 8) /* MIC */);
        printf("[conn] 4-way msg1 -> msg2 (RSN IE %zu bytes)\n", rsn_len);
        send_eapol_key(c, info, rsn, rsn_len, 1);
        g_ev.eapol_msg = 2;
        return;
    }
    if (pairwise && mic && install) {
        /* Message 3: verify MIC, unwrap KDEs, install, msg4 */
        static uint8_t kd_plain[1024];
        int kd_plain_len = 0;
        if (replay <= c->replay && c->have_ptk) {
            uint16_t info = (uint16_t)((c->akm == 8 ? 3 : 2) |
                                       (1 << 3) | (1 << 8) | (1 << 9));
            printf("[conn] msg3 retransmit -> resend msg4\n");
            send_eapol_key(c, info, NULL, 0, 1);
            g_ev.eapol_msg = 4; /* PTK already installed */
            return;
        }
        if (eapol_mic_verify(c, data, len) != 0) {
            printf("[conn] msg3 MIC verify FAILED "
                   "(wrong password?)\n");
            g_ev.eapol_msg = -3;
            return;
        }
        c->replay = replay;
        if (encrypted && kd_len > 0 && (size_t)EK_KDATA + kd_len <= len) {
            kd_plain_len = rt_aes_unwrap(c->kek, data + EK_KDATA,
                                         kd_len, kd_plain);
            if (kd_plain_len < 0) {
                printf("[conn] msg3 key-data unwrap FAILED\n");
                g_ev.eapol_msg = -3;
                return;
            }
            parse_key_data(c, kd_plain, (size_t)kd_plain_len);
        }
        c->have_ptk = 1;
        c->pn_tx = 0;
        c->pn_rx_tk = 0;
        {
            uint16_t info = (uint16_t)((c->akm == 8 ? 3 : 2) |
                                       (1 << 3) | (1 << 8) | (1 << 9));
            printf("[conn] 4-way msg3 ok -> msg4, keys installed\n");
            /* msg4 must go out unprotected even though PTK now
             * installed: send_data_eth skips encryption for
             * ethertype 0x888e. */
            send_eapol_key(c, info, NULL, 0, 1);
        }
        g_ev.eapol_msg = 4;
        return;
    }
    if (!pairwise && mic) {
        /* Group key handshake message 1 */
        static uint8_t kd_plain[1024];
        int kd_plain_len;
        if (!c->have_ptk)
            return;
        if (eapol_mic_verify(c, data, len) != 0) {
            printf("[conn] group msg1 MIC verify FAILED\n");
            return;
        }
        c->replay = replay;
        if (encrypted && kd_len > 0 && (size_t)EK_KDATA + kd_len <= len) {
            kd_plain_len = rt_aes_unwrap(c->kek, data + EK_KDATA,
                                         kd_len, kd_plain);
            if (kd_plain_len >= 0)
                parse_key_data(c, kd_plain, (size_t)kd_plain_len);
        }
        {
            uint16_t info = (uint16_t)((c->akm == 8 ? 3 : 2) |
                                       (1 << 8) | (1 << 9));
            printf("[conn] group rekey -> msg2\n");
            send_eapol_key(c, info, NULL, 0, 1);
        }
        g_ev.eapol_msg = 5;
        return;
    }
}

/* ---------- IP / DHCP / ARP / ICMP / DNS ---------- */

static uint16_t ip_checksum(const uint8_t *data, size_t len)
{
    uint32_t sum = 0;
    while (len > 1) {
        sum += (uint16_t)((data[0] << 8) | data[1]);
        data += 2;
        len -= 2;
    }
    if (len)
        sum += (uint16_t)(data[0] << 8);
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static int send_ipv4(conn_t *c, const uint8_t dst_mac[6],
                     uint32_t dst_ip, uint8_t proto,
                     const uint8_t *payload, size_t payload_len)
{
    static uint8_t pkt[2048];
    size_t total = 20 + payload_len;
    static uint16_t ip_id;
    if (total > sizeof(pkt))
        return -1;
    memset(pkt, 0, 20);
    pkt[0] = 0x45;
    put_be16(pkt + 2, (uint16_t)total);
    put_be16(pkt + 4, ip_id++);
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12] = (uint8_t)(c->ip >> 24); pkt[13] = (uint8_t)(c->ip >> 16);
    pkt[14] = (uint8_t)(c->ip >> 8);  pkt[15] = (uint8_t)c->ip;
    pkt[16] = (uint8_t)(dst_ip >> 24); pkt[17] = (uint8_t)(dst_ip >> 16);
    pkt[18] = (uint8_t)(dst_ip >> 8);  pkt[19] = (uint8_t)dst_ip;
    put_be16(pkt + 10, ip_checksum(pkt, 20));
    memcpy(pkt + 20, payload, payload_len);
    return send_data_eth(c, dst_mac, 0x0800, pkt, total);
}

static int send_udp(conn_t *c, const uint8_t dst_mac[6], uint32_t dst_ip,
                    uint16_t src_port, uint16_t dst_port,
                    const uint8_t *payload, size_t payload_len)
{
    static uint8_t pkt[2048];
    size_t total = 8 + payload_len;
    if (total > sizeof(pkt))
        return -1;
    put_be16(pkt, src_port);
    put_be16(pkt + 2, dst_port);
    put_be16(pkt + 4, (uint16_t)total);
    put_be16(pkt + 6, 0); /* checksum optional for IPv4 */
    memcpy(pkt + 8, payload, payload_len);
    return send_ipv4(c, dst_mac, dst_ip, 17, pkt, total);
}

static void send_dhcp(conn_t *c, int msg_type)
{
    static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    uint8_t pkt[576];
    size_t pos;
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 1; /* BOOTREQUEST */
    pkt[1] = 1; /* Ethernet */
    pkt[2] = 6;
    pkt[4] = (uint8_t)(c->dhcp_xid >> 24);
    pkt[5] = (uint8_t)(c->dhcp_xid >> 16);
    pkt[6] = (uint8_t)(c->dhcp_xid >> 8);
    pkt[7] = (uint8_t)c->dhcp_xid;
    put_be16(pkt + 10, 0x8000); /* broadcast flag */
    memcpy(pkt + 28, c->dev->mac, 6);
    pkt[236] = 0x63; pkt[237] = 0x82; pkt[238] = 0x53; pkt[239] = 0x63;
    pos = 240;
    pkt[pos++] = 53; pkt[pos++] = 1; pkt[pos++] = (uint8_t)msg_type;
    if (msg_type == 3) { /* REQUEST: requested IP + server id */
        pkt[pos++] = 50; pkt[pos++] = 4;
        pkt[pos++] = (uint8_t)(c->dhcp_offer_ip >> 24);
        pkt[pos++] = (uint8_t)(c->dhcp_offer_ip >> 16);
        pkt[pos++] = (uint8_t)(c->dhcp_offer_ip >> 8);
        pkt[pos++] = (uint8_t)c->dhcp_offer_ip;
        pkt[pos++] = 54; pkt[pos++] = 4;
        pkt[pos++] = (uint8_t)(c->dhcp_server_ip >> 24);
        pkt[pos++] = (uint8_t)(c->dhcp_server_ip >> 16);
        pkt[pos++] = (uint8_t)(c->dhcp_server_ip >> 8);
        pkt[pos++] = (uint8_t)c->dhcp_server_ip;
    }
    pkt[pos++] = 55; pkt[pos++] = 4;
    pkt[pos++] = 1; pkt[pos++] = 3; pkt[pos++] = 6; pkt[pos++] = 51;
    pkt[pos++] = 255;
    printf("[conn] DHCP %s xid=0x%08x\n",
           msg_type == 1 ? "DISCOVER" : "REQUEST", c->dhcp_xid);
    send_udp(c, bcast, 0xffffffff, 68, 67, pkt, pos);
}

static void handle_dhcp(conn_t *c, const uint8_t *pkt, size_t len)
{
    uint32_t xid, yiaddr;
    size_t pos;
    int msg_type = 0;
    uint32_t mask = 0, gw = 0, dns = 0, server = 0, lease = 0;
    if (len < 240 || pkt[0] != 2)
        return;
    xid = ((uint32_t)pkt[4] << 24) | ((uint32_t)pkt[5] << 16) |
          ((uint32_t)pkt[6] << 8) | pkt[7];
    if (xid != c->dhcp_xid)
        return;
    yiaddr = ((uint32_t)pkt[16] << 24) | ((uint32_t)pkt[17] << 16) |
             ((uint32_t)pkt[18] << 8) | pkt[19];
    if (pkt[236] != 0x63 || pkt[237] != 0x82)
        return;
    pos = 240;
    while (pos + 2 <= len) {
        uint8_t opt = pkt[pos], olen = pkt[pos + 1];
        const uint8_t *v = pkt + pos + 2;
        if (opt == 255)
            break;
        if (pos + 2 + olen > len)
            break;
        if (opt == 53 && olen >= 1) msg_type = v[0];
        if (olen >= 4) {
            uint32_t val = ((uint32_t)v[0] << 24) | ((uint32_t)v[1] << 16) |
                           ((uint32_t)v[2] << 8) | v[3];
            if (opt == 1) mask = val;
            if (opt == 3) gw = val;
            if (opt == 6) dns = val;
            if (opt == 51) lease = val;
            if (opt == 54) server = val;
        }
        pos += 2 + olen;
    }
    {
        char ipb[16];
        ip_str(yiaddr, ipb);
        printf("[conn] DHCP msg=%d yiaddr=%s lease=%u\n",
               msg_type, ipb, lease);
    }
    if (msg_type == 2 && c->dhcp_state == 0) { /* OFFER */
        c->dhcp_offer_ip = yiaddr;
        c->dhcp_server_ip = server;
        c->dhcp_state = 1;
        send_dhcp(c, 3);
    } else if (msg_type == 5) { /* ACK */
        c->ip = yiaddr;
        c->mask = mask ? mask : 0xffffff00;
        c->gateway = gw;
        c->dns = dns;
        c->dhcp_state = 2;
        {
            char a[16], b[16], d[16], e[16];
            ip_str(c->ip, a); ip_str(c->mask, b);
            ip_str(c->gateway, d); ip_str(c->dns, e);
            printf("[conn] DHCP bound ip=%s mask=%s gw=%s dns=%s\n",
                   a, b, d, e);
        }
    } else if (msg_type == 6) {
        printf("[conn] DHCP NAK, restarting\n");
        c->dhcp_state = 0;
        send_dhcp(c, 1);
    }
}

static void send_arp_request(conn_t *c, uint32_t target_ip)
{
    static const uint8_t bcast[6] = {0xff,0xff,0xff,0xff,0xff,0xff};
    uint8_t pkt[28];
    memset(pkt, 0, sizeof(pkt));
    put_be16(pkt, 1); put_be16(pkt + 2, 0x0800);
    pkt[4] = 6; pkt[5] = 4;
    put_be16(pkt + 6, 1);
    memcpy(pkt + 8, c->dev->mac, 6);
    pkt[14] = (uint8_t)(c->ip >> 24); pkt[15] = (uint8_t)(c->ip >> 16);
    pkt[16] = (uint8_t)(c->ip >> 8);  pkt[17] = (uint8_t)c->ip;
    pkt[24] = (uint8_t)(target_ip >> 24);
    pkt[25] = (uint8_t)(target_ip >> 16);
    pkt[26] = (uint8_t)(target_ip >> 8);
    pkt[27] = (uint8_t)target_ip;
    send_data_eth(c, bcast, 0x0806, pkt, sizeof(pkt));
}

static void handle_arp_packet(conn_t *c, const uint8_t *arp, size_t len)
{
    uint16_t op;
    uint32_t sender_ip, target_ip;
    if (len < 28)
        return;
    op = get_be16(arp + 6);
    sender_ip = ((uint32_t)arp[14] << 24) | ((uint32_t)arp[15] << 16) |
                ((uint32_t)arp[16] << 8) | arp[17];
    target_ip = ((uint32_t)arp[24] << 24) | ((uint32_t)arp[25] << 16) |
                ((uint32_t)arp[26] << 8) | arp[27];
    if (op == 2 && sender_ip == c->gateway) {
        memcpy(c->gateway_mac, arp + 8, 6);
        c->have_gateway_mac = 1;
        {
            char m[18], ipb[16];
            mac_str(c->gateway_mac, m);
            ip_str(sender_ip, ipb);
            printf("[conn] ARP gateway %s = %s\n", ipb, m);
        }
    }
    if (op == 1 && c->ip && target_ip == c->ip) {
        uint8_t pkt[28];
        memset(pkt, 0, sizeof(pkt));
        put_be16(pkt, 1); put_be16(pkt + 2, 0x0800);
        pkt[4] = 6; pkt[5] = 4;
        put_be16(pkt + 6, 2);
        memcpy(pkt + 8, c->dev->mac, 6);
        pkt[14] = (uint8_t)(c->ip >> 24); pkt[15] = (uint8_t)(c->ip >> 16);
        pkt[16] = (uint8_t)(c->ip >> 8);  pkt[17] = (uint8_t)c->ip;
        memcpy(pkt + 18, arp + 8, 6);
        memcpy(pkt + 24, arp + 14, 4);
        send_data_eth(c, arp + 8, 0x0806, pkt, sizeof(pkt));
    }
}

static void send_ping(conn_t *c)
{
    uint8_t pkt[40];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 8; /* echo request */
    put_be16(pkt + 4, c->ping_id);
    put_be16(pkt + 6, c->ping_seq);
    memcpy(pkt + 8, "rt2870-usermode ping", 20);
    put_be16(pkt + 2, ip_checksum(pkt, sizeof(pkt)));
    printf("[conn] ICMP echo -> gateway seq=%u\n", c->ping_seq);
    send_ipv4(c, c->gateway_mac, c->gateway, 1, pkt, sizeof(pkt));
    c->ping_gw_sent = 1;
}

static void send_dns_query(conn_t *c)
{
    /* A query for example.com via gateway MAC to DNS server */
    static const uint8_t qname[] = {
        7,'e','x','a','m','p','l','e',3,'c','o','m',0
    };
    uint8_t pkt[64];
    size_t pos = 12;
    memset(pkt, 0, sizeof(pkt));
    put_be16(pkt, c->dns_id);
    put_be16(pkt + 2, 0x0100); /* RD */
    put_be16(pkt + 4, 1);
    memcpy(pkt + pos, qname, sizeof(qname));
    pos += sizeof(qname);
    put_be16(pkt + pos, 1); pos += 2; /* A */
    put_be16(pkt + pos, 1); pos += 2; /* IN */
    printf("[conn] DNS query example.com -> server\n");
    send_udp(c, c->gateway_mac, c->dns, 53535, 53, pkt, pos);
    c->dns_sent = 1;
}

static void handle_ip_packet(conn_t *c, const uint8_t *ip, size_t len)
{
    size_t ihl;
    uint32_t src, dst;
    if (len < 20 || (ip[0] >> 4) != 4)
        return;
    ihl = (ip[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len)
        return;
    src = ((uint32_t)ip[12] << 24) | ((uint32_t)ip[13] << 16) |
          ((uint32_t)ip[14] << 8) | ip[15];
    dst = ((uint32_t)ip[16] << 24) | ((uint32_t)ip[17] << 16) |
          ((uint32_t)ip[18] << 8) | ip[19];
    if (ip[9] == 17) { /* UDP */
        const uint8_t *udp = ip + ihl;
        size_t udp_len = len - ihl;
        uint16_t sport, dport;
        if (udp_len < 8)
            return;
        sport = get_be16(udp);
        dport = get_be16(udp + 2);
        if (sport == 67 && dport == 68)
            handle_dhcp(c, udp + 8, udp_len - 8);
        else if (sport == 53 && dport == 53535 &&
                 udp_len >= 8 + 12) {
            const uint8_t *dns = udp + 8;
            if (get_be16(dns) == c->dns_id) {
                uint16_t answers = get_be16(dns + 6);
                printf("[conn] DNS response answers=%u\n", answers);
                /* walk to first A record */
                {
                    size_t pos = 12;
                    int q;
                    for (q = 0; q < get_be16(dns + 4) && pos < udp_len - 8; q++) {
                        while (pos < udp_len - 8 && dns[pos])
                            pos += dns[pos] + 1;
                        pos += 1 + 4;
                    }
                    while (answers-- && pos + 12 <= udp_len - 8) {
                        uint16_t type, rdlen;
                        if ((dns[pos] & 0xc0) == 0xc0) pos += 2;
                        else {
                            while (pos < udp_len - 8 && dns[pos])
                                pos += dns[pos] + 1;
                            pos += 1;
                        }
                        if (pos + 10 > udp_len - 8) break;
                        type = get_be16(dns + pos);
                        rdlen = get_be16(dns + pos + 8);
                        if (type == 1 && rdlen == 4 &&
                            pos + 10 + 4 <= udp_len - 8) {
                            printf("[conn] DNS example.com = "
                                   "%u.%u.%u.%u\n",
                                   dns[pos+10], dns[pos+11],
                                   dns[pos+12], dns[pos+13]);
                            break;
                        }
                        pos += 10 + rdlen;
                    }
                }
                c->dns_got = 1;
            }
        }
        return;
    }
    if (ip[9] == 1) { /* ICMP */
        const uint8_t *icmp = ip + ihl;
        size_t icmp_len = len - ihl;
        if (icmp_len < 8)
            return;
        if (icmp[0] == 0 && get_be16(icmp + 4) == c->ping_id) {
            char ipb[16];
            ip_str(src, ipb);
            printf("[conn] ICMP echo reply from %s seq=%u\n",
                   ipb, get_be16(icmp + 6));
            c->ping_gw_got = 1;
        } else if (icmp[0] == 8 && dst == c->ip) {
            static uint8_t reply[2048];
            if (icmp_len <= sizeof(reply)) {
                memcpy(reply, icmp, icmp_len);
                reply[0] = 0;
                put_be16(reply + 2, 0);
                put_be16(reply + 2, ip_checksum(reply, icmp_len));
                /* reply via gateway MAC (same subnet assumption
                 * is fine for a prototype; use AP as next hop) */
                send_ipv4(c, c->last_rx_sa, src, 1, reply, icmp_len);
            }
        }
    }
}

/* ---------- auth / assoc / connect orchestration ---------- */

static void send_deauth(conn_t *c, uint16_t reason)
{
    uint8_t frame[64], enc[128];
    size_t pos = build_mgmt_hdr(frame, 12, c->bss.bssid, c->dev->mac,
                                c->bss.bssid, 0);
    frame[pos++] = (uint8_t)reason;
    frame[pos++] = (uint8_t)(reason >> 8);
    printf("[conn] sending deauth reason=%u\n", reason);
    if (c->pmf >= 1 && c->have_ptk) {
        size_t elen = ccmp_encrypt_frame(c, frame, pos, c->tk, 0, enc);
        tx_frame(c->dev, enc, elen, 1);
    } else {
        tx_frame(c->dev, frame, pos, 1);
    }
}

static int pred_auth_done(conn_t *c)
{
    (void)c;
    return g_ev.auth_status >= 0;
}
static int pred_sae_commit(conn_t *c)
{
    (void)c;
    return g_ev.sae_commit || g_ev.sae_token_len > 0 ||
           (g_ev.auth_status > 0 && g_ev.auth_status != 76);
}
static int pred_sae_confirm(conn_t *c)
{
    (void)c;
    return g_ev.sae_confirm_ok || g_ev.auth_status > 0;
}
static int pred_assoc(conn_t *c)
{
    (void)c;
    return g_ev.assoc_status >= 0;
}
static int pred_eapol4(conn_t *c)
{
    (void)c;
    /* 5 = group rekey handled, which can only happen after the
     * 4-way handshake completed (have_ptk), so it also counts. */
    return g_ev.eapol_msg == 4 || g_ev.eapol_msg == 5 ||
           g_ev.eapol_msg < 0;
}
static int pred_dhcp(conn_t *c)
{
    return c->dhcp_state == 2;
}
static int pred_gw_mac(conn_t *c)
{
    return c->have_gateway_mac;
}
static int pred_ping(conn_t *c)
{
    return c->ping_gw_got;
}
static int pred_dns(conn_t *c)
{
    return c->dns_got;
}

static int do_open_auth(conn_t *c)
{
    int attempt;
    for (attempt = 0; attempt < 3; attempt++) {
        uint8_t frame[64];
        size_t pos = build_mgmt_hdr(frame, 11, c->bss.bssid,
                                    c->dev->mac, c->bss.bssid, 0);
        frame[pos++] = 0; frame[pos++] = 0; /* alg open */
        frame[pos++] = 1; frame[pos++] = 0; /* seq 1 */
        frame[pos++] = 0; frame[pos++] = 0; /* status */
        g_ev.auth_status = -1;
        printf("[conn] open-system auth attempt %d\n", attempt + 1);
        tx_frame(c->dev, frame, pos, 1);
        if (wait_for(c, 1000, pred_auth_done)) {
            if (g_ev.auth_status == 0)
                return 0;
            printf("[conn] auth rejected status=%d\n", g_ev.auth_status);
            return -1;
        }
    }
    printf("[conn] auth timeout\n");
    return -1;
}

static int send_sae_commit(conn_t *c, const uint8_t *token,
                           size_t token_len)
{
    static uint8_t frame[512];
    size_t pos = build_mgmt_hdr(frame, 11, c->bss.bssid, c->dev->mac,
                                c->bss.bssid, 0);
    frame[pos++] = 3; frame[pos++] = 0; /* alg SAE */
    frame[pos++] = 1; frame[pos++] = 0; /* seq commit */
    frame[pos++] = 0; frame[pos++] = 0; /* status */
    frame[pos++] = 19; frame[pos++] = 0; /* group 19 */
    if (token_len) {
        memcpy(frame + pos, token, token_len);
        pos += token_len;
    }
    rt_bn_to_be(&c->sae.commit_scalar, frame + pos); pos += 32;
    rt_bn_to_be(&c->sae.commit_element.x, frame + pos); pos += 32;
    rt_bn_to_be(&c->sae.commit_element.y, frame + pos); pos += 32;
    printf("[conn] SAE commit TX (%zu bytes%s)\n", pos,
           token_len ? ", with anti-clogging token" : "");
    return tx_frame(c->dev, frame, pos, 1);
}

static int send_sae_confirm(conn_t *c)
{
    uint8_t frame[128], confirm[32];
    size_t pos = build_mgmt_hdr(frame, 11, c->bss.bssid, c->dev->mac,
                                c->bss.bssid, 0);
    c->sae.send_confirm++;
    frame[pos++] = 3; frame[pos++] = 0;
    frame[pos++] = 2; frame[pos++] = 0; /* seq confirm */
    frame[pos++] = 0; frame[pos++] = 0;
    frame[pos++] = (uint8_t)c->sae.send_confirm;
    frame[pos++] = (uint8_t)(c->sae.send_confirm >> 8);
    rt_sae_confirm(&c->sae, 1, c->sae.send_confirm, confirm);
    memcpy(frame + pos, confirm, 32);
    pos += 32;
    printf("[conn] SAE confirm TX sc=%u\n", c->sae.send_confirm);
    return tx_frame(c->dev, frame, pos, 1);
}

static int do_sae_auth(conn_t *c)
{
    uint8_t random64[64];
    int attempt;
    DWORD t0 = GetTickCount();
    printf("[conn] SAE deriving PWE (Hunting-and-Pecking)...\n");
    if (rt_sae_derive_pwe(&c->sae, c->dev->mac, c->bss.bssid,
                          c->password) != 0) {
        printf("[conn] SAE PWE derivation failed\n");
        return -1;
    }
    fill_random(random64, sizeof(random64));
    if (rt_sae_make_commit(&c->sae, random64) != 0) {
        printf("[conn] SAE commit generation failed\n");
        return -1;
    }
    printf("[conn] SAE commit ready (%lu ms)\n",
           (unsigned long)(GetTickCount() - t0));
    for (attempt = 0; attempt < 4; attempt++) {
        g_ev.auth_status = -1;
        g_ev.sae_commit = 0;
        g_ev.sae_token_len = 0;
        send_sae_commit(c, NULL, 0);
        if (!wait_for(c, 1500, pred_sae_commit)) {
            printf("[conn] SAE commit timeout, retry\n");
            continue;
        }
        if (g_ev.sae_token_len > 0) {
            /* resend with token, then wait for real commit */
            uint8_t token[64];
            size_t tlen = g_ev.sae_token_len;
            memcpy(token, g_ev.sae_token, tlen);
            g_ev.auth_status = -1;
            g_ev.sae_token_len = 0;
            send_sae_commit(c, token, tlen);
            if (!wait_for(c, 1500, pred_sae_commit)) {
                printf("[conn] SAE commit (token) timeout\n");
                continue;
            }
        }
        if (!g_ev.sae_commit) {
            printf("[conn] SAE commit rejected status=%d\n",
                   g_ev.auth_status);
            return -1;
        }
        break;
    }
    if (!g_ev.sae_commit) {
        printf("[conn] SAE commit failed after retries\n");
        return -1;
    }
    for (attempt = 0; attempt < 4; attempt++) {
        g_ev.auth_status = -1;
        g_ev.sae_confirm_ok = 0;
        send_sae_confirm(c);
        if (wait_for(c, 1500, pred_sae_confirm)) {
            if (g_ev.sae_confirm_ok) {
                printf("[conn] SAE authentication complete\n");
                return 0;
            }
            printf("[conn] SAE confirm rejected status=%d "
                   "(wrong password?)\n", g_ev.auth_status);
            return -1;
        }
        printf("[conn] SAE confirm timeout, retry\n");
    }
    return -1;
}

static int do_assoc(conn_t *c)
{
    static const uint8_t rates[] = {
        0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24,
        0x30, 0x48, 0x60, 0x6c
    };
    int attempt;
    for (attempt = 0; attempt < 3; attempt++) {
        uint8_t frame[512];
        size_t pos = build_mgmt_hdr(frame, 0, c->bss.bssid,
                                    c->dev->mac, c->bss.bssid, 0);
        uint16_t cap = 0x0001; /* ESS */
        if (c->bss.privacy) cap |= 0x0010;
        if (c->bss.capability & 0x0020) cap |= 0x0020; /* short preamble */
        if (c->bss.capability & 0x0400) cap |= 0x0400; /* short slot */
        frame[pos++] = (uint8_t)cap;
        frame[pos++] = (uint8_t)(cap >> 8);
        frame[pos++] = 10; frame[pos++] = 0; /* listen interval */
        frame[pos++] = 0;
        frame[pos++] = (uint8_t)c->bss.ssid_len;
        memcpy(frame + pos, c->bss.ssid, c->bss.ssid_len);
        pos += c->bss.ssid_len;
        frame[pos++] = 1;
        frame[pos++] = 8;
        memcpy(frame + pos, rates, 8);
        pos += 8;
        frame[pos++] = 3; frame[pos++] = 1;
        frame[pos++] = c->bss.channel;
        frame[pos++] = 50;
        frame[pos++] = 4;
        memcpy(frame + pos, rates + 8, 4);
        pos += 4;
        if (c->akm != 0)
            pos += build_rsn_ie(c, frame + pos);
        g_ev.assoc_status = -1;
        printf("[conn] association request attempt %d\n", attempt + 1);
        tx_frame(c->dev, frame, pos, 1);
        if (wait_for(c, 1500, pred_assoc)) {
            if (g_ev.assoc_status == 0) {
                printf("[conn] associated, AID=%u\n", c->aid);
                return 0;
            }
            printf("[conn] association rejected status=%d\n",
                   g_ev.assoc_status);
            return -1;
        }
    }
    printf("[conn] association timeout\n");
    return -1;
}

/* Set BSSID register + channel, run auth/assoc/4-way/DHCP/checks,
 * then hold the connection for hold_seconds (0 = until stop flag
 * / Ctrl+C). Returns 0 if IP connectivity was established. */
static int do_connect_bss(dev_t *dev, const rt2870_bss_entry *bss,
                          const char *password, int force_akm,
                          int hold_seconds)
{
    conn_t *c = &g_conn;
    char bssid_str[18];
    int attempt_akm[2];
    int n_attempts = 0, ai;
    int connected = 0;

    memset(c, 0, sizeof(*c));
    memset(&g_ev, 0, sizeof(g_ev));
    g_ev.auth_status = -1;
    g_ev.assoc_status = -1;
    c->dev = dev;
    c->bss = *bss;
    memcpy(c->ssid, bss->ssid, bss->ssid_len);
    c->ssid[bss->ssid_len] = 0;
    snprintf(c->password, sizeof(c->password), "%s",
             password ? password : "");
    c->last_frame_tick = GetTickCount();
    c->last_beacon_tick = GetTickCount();
    mac_str(bss->bssid, bssid_str);

    if (!bss->rsn_present && !bss->privacy) {
        attempt_akm[n_attempts++] = 0;
    } else if (force_akm == 8 || force_akm == 2) {
        attempt_akm[n_attempts++] = force_akm;
    } else {
        if (bss->wpa3_sae) attempt_akm[n_attempts++] = 8;
        if (bss->wpa2_psk) attempt_akm[n_attempts++] = 2;
    }
    if (n_attempts == 0) {
        printf("[conn] %s: no supported AKM (WPA2-PSK/WPA3-SAE/open)\n",
               c->ssid);
        return -1;
    }
    if (attempt_akm[0] != 0 && !c->password[0]) {
        printf("[conn] password required for %s\n", c->ssid);
        return -1;
    }

    printf("[conn] connecting to %s (%s) ch%u\n",
           c->ssid, bssid_str, bss->channel);
    if (config_channel(dev, bss->channel) != 0) {
        printf("[conn] channel config failed\n");
        return -1;
    }
    /* BSSID register so hardware ACK/filter match this BSS */
    {
        uint32_t dw0, dw1;
        memcpy(&dw0, bss->bssid, 4);
        dw1 = (uint32_t)bss->bssid[4] | ((uint32_t)bss->bssid[5] << 8) |
              (3u << 16); /* BSS_ID_MASK=3 */
        reg_write(dev, MAC_BSSID_DW0, dw0);
        reg_write(dev, MAC_BSSID_DW1, dw1);
    }
    led_set(dev, 1);

    for (ai = 0; ai < n_attempts && !connected; ai++) {
        c->akm = attempt_akm[ai];
        c->pmf = 0;
        if (c->akm == 8)
            c->pmf = 2;
        else if (c->akm == 2 && bss->pmf_required)
            c->pmf = 2;
        else if (c->akm == 2 && bss->pmf_capable)
            c->pmf = 1;
        c->have_ptk = 0;
        c->have_gtk = 0;
        c->have_igtk = 0;
        c->deauthed = 0;
        printf("[conn] trying %s (PMF %s)\n",
               c->akm == 8 ? "WPA3-SAE" :
               c->akm == 2 ? "WPA2-PSK" : "open",
               c->pmf == 2 ? "required" :
               c->pmf == 1 ? "capable" : "off");

        if (c->akm == 2) {
            DWORD t0 = GetTickCount();
            rt_pbkdf2_sha1((const uint8_t *)c->password,
                           strlen(c->password),
                           c->bss.ssid, c->bss.ssid_len,
                           4096, c->pmk, 32);
            printf("[conn] PMK derived via PBKDF2 (%lu ms)\n",
                   (unsigned long)(GetTickCount() - t0));
        }
        if (c->akm == 8) {
            if (do_sae_auth(c) != 0)
                continue;
        } else {
            if (do_open_auth(c) != 0)
                continue;
        }
        /* Reset BEFORE association: the AP sends EAPOL msg1
         * immediately after the assoc response, and rx_poll()
         * inside do_assoc()'s wait processes aggregated frames,
         * so the whole 4-way handshake can complete before
         * do_assoc() returns. Resetting after assoc (v0.4.1 bug)
         * discarded that completion and waited for a msg1 that
         * would never come again. */
        g_ev.eapol_msg = 0;
        if (do_assoc(c) != 0)
            continue;
        if (c->akm != 0) {
            if (g_ev.eapol_msg == 4 || g_ev.eapol_msg == 5)
                printf("[conn] 4-way handshake already complete "
                       "(finished during association)\n");
            else
                printf("[conn] waiting for 4-way handshake msg1...\n");
            if (!wait_for(c, 5000, pred_eapol4) ||
                (g_ev.eapol_msg != 4 && g_ev.eapol_msg != 5)) {
                printf("[conn] 4-way handshake failed\n");
                send_deauth(c, 1);
                continue;
            }
            printf("[conn] 4-way handshake complete "
                   "(GTK %s, IGTK %s)\n",
                   c->have_gtk ? "ok" : "missing",
                   c->have_igtk ? "ok" : "missing");
        }
        connected = 1;
    }
    if (!connected) {
        printf("[conn] connection failed\n");
        led_set(dev, 0);
        return -1;
    }
    printf("[conn] CONNECTED to %s via %s, AID=%u\n", c->ssid,
           c->akm == 8 ? "WPA3-SAE" :
           c->akm == 2 ? "WPA2-PSK" : "open", c->aid);
    led_set(dev, 1);

    /* DHCP */
    {
        uint8_t rnd[4];
        int tries;
        fill_random(rnd, 4);
        c->dhcp_xid = ((uint32_t)rnd[0] << 24) | ((uint32_t)rnd[1] << 16) |
                      ((uint32_t)rnd[2] << 8) | rnd[3];
        c->dhcp_state = 0;
        c->ip = 0;
        for (tries = 0; tries < 4 && c->dhcp_state != 2; tries++) {
            if (c->dhcp_state == 0)
                send_dhcp(c, 1);
            else if (c->dhcp_state == 1)
                send_dhcp(c, 3);
            wait_for(c, 3000, pred_dhcp);
            if (c->deauthed || g_connect_stop)
                break;
        }
    }
    if (c->dhcp_state != 2) {
        printf("[conn] DHCP failed (no lease)\n");
        send_deauth(c, 3);
        led_set(dev, 0);
        return -1;
    }

    /* Reachability: ARP gateway, ping gateway, DNS query */
    if (c->gateway) {
        int tries;
        for (tries = 0; tries < 3 && !c->have_gateway_mac; tries++) {
            send_arp_request(c, c->gateway);
            wait_for(c, 1000, pred_gw_mac);
        }
        if (c->have_gateway_mac) {
            fill_random((uint8_t *)&c->ping_id, 2);
            c->ping_seq = 1;
            send_ping(c);
            wait_for(c, 2000, pred_ping);
            if (!c->ping_gw_got) {
                c->ping_seq = 2;
                send_ping(c);
                wait_for(c, 2000, pred_ping);
            }
            printf("[conn] gateway ping: %s\n",
                   c->ping_gw_got ? "OK" : "no reply");
            if (c->dns) {
                fill_random((uint8_t *)&c->dns_id, 2);
                send_dns_query(c);
                wait_for(c, 3000, pred_dns);
                printf("[conn] DNS: %s\n",
                       c->dns_got ? "OK" : "no reply");
            }
        } else {
            printf("[conn] gateway ARP: no reply\n");
        }
    }

    /* Hold loop */
    {
        DWORD start = GetTickCount();
        printf("[conn] holding connection%s; "
               "Ctrl+C / Disconnect to end\n",
               hold_seconds > 0 ? "" : " (until stopped)");
        while (!g_connect_stop && !c->deauthed) {
            if (hold_seconds > 0 &&
                (int)(GetTickCount() - start) >= hold_seconds * 1000)
                break;
            rx_poll(c, 500); /* LED stays steady on while connected */
            if ((int)(GetTickCount() - c->last_beacon_tick) > 15000) {
                printf("[conn] no beacon for 15s, link may be lost\n");
                c->last_beacon_tick = GetTickCount();
            }
        }
        if (c->deauthed)
            printf("[conn] disconnected by AP\n");
    }
    if (!c->deauthed)
        send_deauth(c, 3);
    led_set(dev, 0);
    printf("[conn] disconnected\n");
    return 0;
}

#endif /* RT2870_CONNECT_H */
