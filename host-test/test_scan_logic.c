/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../driver/scan_logic.h"

static size_t build_beacon(uint8_t *buf, const char *ssid, int channel,
                           int wpa3)
{
    size_t pos = 0;
    memset(buf, 0, 256);
    buf[0] = 0x80; /* beacon */
    memset(buf + 4, 0xff, 6);
    memcpy(buf + 10, "\x00\x11\x22\x33\x44\x55", 6);
    memcpy(buf + 16, "\x00\x11\x22\x33\x44\x55", 6);
    pos = RT2870_MGMT_HDR_LEN + 8;      /* timestamp */
    buf[pos++] = 100; buf[pos++] = 0;   /* beacon interval */
    buf[pos++] = 0x11; buf[pos++] = 0x04; /* capability: ESS+privacy */
    buf[pos++] = 0;                     /* SSID */
    buf[pos++] = (uint8_t)strlen(ssid);
    memcpy(buf + pos, ssid, strlen(ssid));
    pos += strlen(ssid);
    buf[pos++] = 3; buf[pos++] = 1;     /* DS params */
    buf[pos++] = (uint8_t)channel;
    /* RSN IE */
    buf[pos++] = 48;
    {
        size_t len_at = pos++;
        size_t start = pos;
        buf[pos++] = 1; buf[pos++] = 0;             /* version */
        memcpy(buf + pos, "\x00\x0f\xac\x04", 4); pos += 4; /* group CCMP */
        buf[pos++] = 1; buf[pos++] = 0;             /* pairwise count */
        memcpy(buf + pos, "\x00\x0f\xac\x04", 4); pos += 4; /* CCMP */
        buf[pos++] = 1; buf[pos++] = 0;             /* AKM count */
        if (wpa3)
            memcpy(buf + pos, "\x00\x0f\xac\x08", 4); /* SAE */
        else
            memcpy(buf + pos, "\x00\x0f\xac\x02", 4); /* PSK */
        pos += 4;
        /* RSN caps: MFPC|MFPR for WPA3, none for WPA2 */
        buf[pos++] = wpa3 ? 0xc0 : 0x00;
        buf[pos++] = 0x00;
        buf[pos++] = 0; buf[pos++] = 0;             /* PMKID count */
        memcpy(buf + pos, "\x00\x0f\xac\x06", 4); pos += 4; /* BIP */
        buf[len_at] = (uint8_t)(pos - start);
    }
    return pos;
}

int main(void)
{
    uint8_t frame[256];
    rt2870_bss_entry e;
    size_t len;
    uint8_t mac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    uint8_t probe[128];

    assert(rt2870_channel_freq_mhz(1) == 2412);
    assert(rt2870_channel_freq_mhz(13) == 2472);
    assert(rt2870_channel_freq_mhz(14) == 2484);
    assert(rt2870_channel_freq_mhz(15) == 0);

    len = build_beacon(frame, "test-ap", 6, 0);
    assert(rt2870_parse_beacon(frame, len, &e) == 0);
    assert(e.ssid_len == 7 && memcmp(e.ssid, "test-ap", 7) == 0);
    assert(e.channel == 6 && e.privacy && e.rsn_present);
    assert(e.wpa2_psk && !e.wpa3_sae && e.ccmp);
    assert(!e.pmf_capable && !e.pmf_required && e.bip);
    assert(memcmp(e.bssid, "\x00\x11\x22\x33\x44\x55", 6) == 0);

    len = build_beacon(frame, "wpa3-ap", 11, 1);
    assert(rt2870_parse_beacon(frame, len, &e) == 0);
    assert(e.wpa3_sae && !e.wpa2_psk);
    assert(e.pmf_capable && e.pmf_required && e.bip);

    /* truncated / wrong subtype rejected */
    assert(rt2870_parse_beacon(frame, 10, &e) != 0);
    frame[0] = 0x00; /* association request */
    assert(rt2870_parse_beacon(frame, len, &e) != 0);

    len = rt2870_build_probe_req(probe, sizeof(probe), mac, NULL, 0, 7);
    assert(len == RT2870_MGMT_HDR_LEN + 2 + 2 + 12);
    assert(probe[0] == 0x40 && probe[24] == 0 && probe[25] == 0);
    len = rt2870_build_probe_req(probe, sizeof(probe), mac,
                                 (const uint8_t *)"abc", 3, 7);
    assert(len == RT2870_MGMT_HDR_LEN + 2 + 3 + 2 + 12);
    assert(memcmp(probe + 26, "abc", 3) == 0);
    assert(rt2870_build_probe_req(probe, 10, mac, NULL, 0, 0) == 0);


    /* TX packet framing: TXINFO + TXWI + probe + pads */
    {
        uint8_t pkt[256];
        size_t plen = rt2870_build_probe_req(probe, sizeof(probe), mac,
                                             NULL, 0, 0);
        size_t total = rt2870_build_tx_packet(pkt, sizeof(pkt),
                                              probe, plen);
        uint32_t txinfo, txwi1;
        assert(total == ((4 + 16 + plen + 3) & ~(size_t)3) + 4);
        txinfo = rt2870_get_le32(pkt);
        assert((txinfo & 0xffff) == total - 4 - 4);
        assert(txinfo & 0x01000000u);            /* WIV */
        assert(((txinfo >> 25) & 0x3) == 2);     /* QSEL */
        txwi1 = rt2870_get_le32(pkt + 8);
        assert(txwi1 & 0x2);                     /* NSEQ */
        assert(((txwi1 >> 8) & 0xff) == 0xff);   /* WCID */
        assert(((txwi1 >> 16) & 0x0fff) == plen);
        assert(memcmp(pkt + 20, probe, plen) == 0);
        assert(rt2870_build_tx_packet(pkt, 10, probe, plen) == 0);
    }

    /* RX packet parsing: RXINFO + RXWI(16) + beacon + pad + RXD */
    {
        uint8_t rx[512];
        rt2870_rx_frame rf;
        size_t blen = build_beacon(frame, "rx-ap", 1, 0);
        size_t pkt_len = 16 + ((blen + 3) & ~(size_t)3);
        memset(rx, 0, sizeof(rx));
        rt2870_put_le32(rx, (uint32_t)pkt_len);          /* RXINFO */
        rt2870_put_le32(rx + 4, (uint32_t)blen << 16);   /* RXWI W0 */
        rx[4 + 8] = 40;                                  /* RSSI0 */
        memcpy(rx + 20, frame, blen);
        assert(rt2870_parse_rx_packet(rx, 4 + pkt_len + 4, &rf) == 0);
        assert(rf.frame == rx + 20 && rf.frame_len == blen);
        assert(rf.rssi_raw == 40);
        assert(rt2870_parse_beacon(rf.frame, rf.frame_len, &e) == 0);
        assert(e.ssid_len == 5 && memcmp(e.ssid, "rx-ap", 5) == 0);
        assert(rt2870_parse_rx_packet(rx, 10, &rf) != 0);
        rt2870_put_le32(rx, 0);                          /* bad pkt_len */
        assert(rt2870_parse_rx_packet(rx, sizeof(rx), &rf) != 0);
    }

    puts("scan_logic: all tests passed");
    return 0;
}
