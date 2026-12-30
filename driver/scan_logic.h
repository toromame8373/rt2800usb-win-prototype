/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Portable 802.11 scan logic for the RT2870 WiFiCx prototype:
 * channel table (2.4 GHz), beacon / probe-response parsing into a
 * BSS entry, and RSN IE classification (WPA2-PSK / WPA3-SAE / PMF).
 * No OS dependencies so host tests can exercise it; the kernel side
 * feeds it raw management frames from the RX path.
 */
#ifndef RT2870_SCAN_LOGIC_H
#define RT2870_SCAN_LOGIC_H

#ifdef RT2870_KERNEL
/* Kernel build: ntddk.h already included by the .c file. */
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long size_t;
/* memcpy/memset are compiler intrinsics in kernel mode */
void *memcpy(void *, const void *, size_t);
void *memset(void *, int, size_t);
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

/* ---- 2.4 GHz channels (JP: 1-13, plus 14 for 802.11b) ---- */
static inline int rt2870_channel_freq_mhz(int channel)
{
    if (channel >= 1 && channel <= 13)
        return 2407 + channel * 5;
    if (channel == 14)
        return 2484;
    return 0;
}

#define RT2870_SCAN_CHANNEL_COUNT 14

/* ---- BSS entry produced from a beacon / probe response ---- */
#define RT2870_SSID_MAX 32

typedef struct {
    uint8_t  bssid[6];
    uint8_t  ssid[RT2870_SSID_MAX];
    uint8_t  ssid_len;
    uint8_t  channel;        /* from DS Parameter Set IE, 0 = unknown */
    uint16_t capability;     /* Capability Information field */
    int8_t   rssi_dbm;       /* filled by RX path, 0 = unknown */
    uint8_t  privacy;        /* capability privacy bit */
    uint8_t  rsn_present;
    uint8_t  wpa2_psk;       /* RSN AKM 00-0F-AC:2 */
    uint8_t  wpa3_sae;       /* RSN AKM 00-0F-AC:8 */
    uint8_t  pmf_capable;    /* RSN MFPC */
    uint8_t  pmf_required;   /* RSN MFPR */
    uint8_t  ccmp;           /* RSN pairwise CCMP 00-0F-AC:4 */
    uint8_t  bip;            /* RSN group mgmt BIP 00-0F-AC:6 */
} rt2870_bss_entry;

/* 802.11 management frame layout: FC(2) Dur(2) DA(6) SA(6) BSSID(6)
 * Seq(2), then beacon/probe-resp fixed params: Timestamp(8)
 * BeaconInterval(2) Capability(2), then tagged IEs. */
#define RT2870_MGMT_HDR_LEN   24
#define RT2870_BEACON_FIXED   12

static inline int rt2870_parse_beacon(const uint8_t *frame, size_t len,
                                      rt2870_bss_entry *out)
{
    uint16_t fc;
    size_t pos;

    if (!frame || !out || len < RT2870_MGMT_HDR_LEN + RT2870_BEACON_FIXED)
        return -1;
    fc = (uint16_t)(frame[0] | (frame[1] << 8));
    /* type 0 (management), subtype 8 (beacon) or 5 (probe response) */
    if (((fc >> 2) & 0x3) != 0)
        return -1;
    if (((fc >> 4) & 0xf) != 8 && ((fc >> 4) & 0xf) != 5)
        return -1;

    memset(out, 0, sizeof(*out));
    memcpy(out->bssid, frame + 16, 6);
    out->capability = (uint16_t)(frame[RT2870_MGMT_HDR_LEN + 10] |
                                 (frame[RT2870_MGMT_HDR_LEN + 11] << 8));
    out->privacy = (out->capability & 0x0010) ? 1 : 0;

    pos = RT2870_MGMT_HDR_LEN + RT2870_BEACON_FIXED;
    while (pos + 2 <= len) {
        uint8_t id = frame[pos];
        uint8_t ie_len = frame[pos + 1];
        const uint8_t *ie = frame + pos + 2;
        if (pos + 2 + ie_len > len)
            break; /* truncated IE: keep what we have */
        switch (id) {
        case 0: /* SSID */
            if (ie_len <= RT2870_SSID_MAX) {
                memcpy(out->ssid, ie, ie_len);
                out->ssid_len = ie_len;
            }
            break;
        case 3: /* DS Parameter Set: current channel */
            if (ie_len >= 1 && ie[0] >= 1 && ie[0] <= 14)
                out->channel = ie[0];
            break;
        case 48: /* RSN */
            out->rsn_present = 1;
            if (ie_len >= 2 + 4 + 2) {
                size_t p = 2; /* version */
                uint16_t count, i;
                p += 4;       /* group cipher suite */
                count = (uint16_t)(ie[p] | (ie[p + 1] << 8));
                p += 2;
                for (i = 0; i < count && p + 4 <= ie_len; i++, p += 4) {
                    if (ie[p] == 0x00 && ie[p + 1] == 0x0f &&
                        ie[p + 2] == 0xac && ie[p + 3] == 4)
                        out->ccmp = 1;
                }
                if (i < count)
                    break; /* truncated pairwise list: do not
                            * misread following fields */
                if (p + 2 <= ie_len) {
                    count = (uint16_t)(ie[p] | (ie[p + 1] << 8));
                    p += 2;
                    for (i = 0; i < count && p + 4 <= ie_len; i++, p += 4) {
                        if (ie[p] == 0x00 && ie[p + 1] == 0x0f &&
                            ie[p + 2] == 0xac) {
                            if (ie[p + 3] == 2)
                                out->wpa2_psk = 1;
                            if (ie[p + 3] == 8)
                                out->wpa3_sae = 1;
                        }
                    }
                    if (i < count)
                        break; /* truncated AKM list */
                }
                if (p + 2 <= ie_len) { /* RSN capabilities */
                    uint16_t caps = (uint16_t)(ie[p] | (ie[p + 1] << 8));
                    out->pmf_capable  = (caps & 0x0080) ? 1 : 0; /* MFPC */
                    out->pmf_required = (caps & 0x0040) ? 1 : 0; /* MFPR */
                    p += 2;
                    /* PMKID count (2) + PMKIDs, then group mgmt cipher */
                    if (p + 2 <= ie_len) {
                        uint16_t pmkids =
                            (uint16_t)(ie[p] | (ie[p + 1] << 8));
                        p += 2 + (size_t)pmkids * 16;
                        if (p + 4 <= ie_len &&
                            ie[p] == 0x00 && ie[p + 1] == 0x0f &&
                            ie[p + 2] == 0xac && ie[p + 3] == 6)
                            out->bip = 1;
                    }
                }
            }
            break;
        default:
            break;
        }
        pos += 2 + ie_len;
    }
    return 0;
}

/* Build a broadcast probe request (wildcard or directed SSID).
 * Returns frame length, or 0 if the buffer is too small.
 * Supported rates IE advertises 1/2/5.5/11 + 6/9/12/18/24/36/48/54. */
static inline size_t rt2870_build_probe_req(uint8_t *buf, size_t cap,
                                            const uint8_t mac[6],
                                            const uint8_t *ssid,
                                            uint8_t ssid_len,
                                            uint16_t seq)
{
    static const uint8_t rates[] = {
        0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24,
        0x30, 0x48, 0x60, 0x6c
    };
    size_t need = RT2870_MGMT_HDR_LEN + 2 + ssid_len + 2 + sizeof(rates);
    size_t pos = 0;
    int i;

    if (!buf || cap < need || ssid_len > RT2870_SSID_MAX)
        return 0;
    memset(buf, 0, need);
    buf[0] = 0x40; /* management, probe request */
    for (i = 0; i < 6; i++)
        buf[4 + i] = 0xff;              /* DA = broadcast */
    memcpy(buf + 10, mac, 6);           /* SA */
    for (i = 0; i < 6; i++)
        buf[16 + i] = 0xff;             /* BSSID = broadcast */
    buf[22] = (uint8_t)((seq & 0x0f) << 4);
    buf[23] = (uint8_t)(seq >> 4);
    pos = RT2870_MGMT_HDR_LEN;
    buf[pos++] = 0;                     /* SSID IE */
    buf[pos++] = ssid_len;
    if (ssid_len) {
        memcpy(buf + pos, ssid, ssid_len);
        pos += ssid_len;
    }
    buf[pos++] = 1;                     /* Supported Rates IE */
    buf[pos++] = (uint8_t)sizeof(rates);
    memcpy(buf + pos, rates, sizeof(rates));
    pos += sizeof(rates);
    return pos;
}

/* ---- USB TX/RX descriptor framing (rt2800usb) ----
 * TX bulk-OUT packet: | TXINFO(4) | TXWI(16) | 802.11 frame | pad |
 * USB end pad(4) |  (Linux rt2800usb_write_tx_desc /
 * rt2800usb_get_tx_data_len / rt2800_write_tx_data).
 * RX bulk-IN packet:  | RXINFO(4) | RXWI(16) | 802.11 frame | pad |
 * RXD(4) | USB pad |  (Linux rt2800usb_fill_rxdone). RXWI size is
 * 4 words on RT2860 (rt2800_get_txwi_rxwi_size), so the 802.11
 * frame starts at offset 20, not 28. */
#define RT2870_TXINFO_SIZE 4
#define RT2870_TXWI_SIZE   16
#define RT2870_RXINFO_SIZE 4
#define RT2870_RXWI_SIZE   16
#define RT2870_RX_FRAME_OFFSET (RT2870_RXINFO_SIZE + RT2870_RXWI_SIZE)

static inline void rt2870_put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static inline uint32_t rt2870_get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Wrap an 802.11 management frame for bulk-OUT on the AC_VO queue
 * (first bulk-OUT endpoint). CCK 1 Mbit/s (PHYMODE=0, MCS=0), no ACK
 * expected (broadcast), hardware sequence generation (NSEQ), WCID
 * 0xff (no station / no encryption). Returns total packet length
 * including pads, or 0 if the buffer is too small. */
static inline size_t rt2870_build_tx_packet(uint8_t *buf, size_t cap,
                                            const uint8_t *frame,
                                            size_t frame_len)
{
    size_t body = RT2870_TXINFO_SIZE + RT2870_TXWI_SIZE + frame_len;
    size_t padded = (body + 3) & ~(size_t)3;
    size_t total = padded + 4; /* USB end pad */
    uint32_t txinfo, txwi1;
    if (!buf || !frame || cap < total || frame_len > 0x0fff)
        return 0;
    memset(buf, 0, total);
    /* TXINFO_W0: USB_DMA_TX_PKT_LEN (0xffff) = padded - TXINFO,
     * WIV (0x01000000), QSEL=2 (0x06000000, EDCA queue). */
    txinfo = (uint32_t)(padded - RT2870_TXINFO_SIZE) |
             0x01000000u | (2u << 25);
    rt2870_put_le32(buf, txinfo);
    /* TXWI word0: MCS=0, PHYMODE=0 (CCK). */
    rt2870_put_le32(buf + 4, 0);
    /* TXWI word1: NSEQ (0x2), WCID 0xff (0xff00),
     * MPDU_TOTAL_BYTE_COUNT (0x0fff0000), PACKETID_QUEUE=0 (AC_VO),
     * PACKETID_ENTRY=1 (0xc0000000). */
    txwi1 = 0x00000002u | (0xffu << 8) |
            ((uint32_t)frame_len << 16) | (1u << 30);
    rt2870_put_le32(buf + 8, txwi1);
    /* TXWI words 2/3 (IV/EIV) stay zero. */
    memcpy(buf + RT2870_TXINFO_SIZE + RT2870_TXWI_SIZE, frame, frame_len);
    return total;
}

typedef struct {
    const uint8_t *frame;   /* 802.11 frame inside the RX packet */
    size_t frame_len;       /* MPDU byte count (may include FCS) */
    size_t consumed;        /* bytes this RX packet occupies */
    uint16_t pkt_len;       /* RXINFO USB_DMA_RX_PKT_LEN */
    uint8_t rssi_raw;       /* RXWI W2 RSSI0 (AGC value, 0=invalid) */
} rt2870_rx_frame;

/* Parse one RX bulk-IN packet. Returns 0 on success. consumed lets
 * the caller walk aggregated transfers frame by frame. */
static inline int rt2870_parse_rx_packet(const uint8_t *buf, size_t len,
                                         rt2870_rx_frame *out)
{
    uint32_t rxinfo, rxwi0, rxwi2;
    size_t pkt_len, mpdu, avail;
    if (!buf || !out || len < RT2870_RX_FRAME_OFFSET + 4)
        return -1;
    rxinfo = rt2870_get_le32(buf);
    pkt_len = rxinfo & 0xffff; /* RXINFO_W0_USB_DMA_RX_PKT_LEN */
    /* pkt_len covers RXWI + frame + pad; RXD(4) follows it. */
    if (pkt_len < RT2870_RXWI_SIZE + 10 || pkt_len > 3840)
        return -1;
    if (RT2870_RXINFO_SIZE + pkt_len > len)
        return -1;
    rxwi0 = rt2870_get_le32(buf + RT2870_RXINFO_SIZE);
    rxwi2 = rt2870_get_le32(buf + RT2870_RXINFO_SIZE + 8);
    mpdu = (rxwi0 >> 16) & 0x0fff; /* RXWI_W0_MPDU_TOTAL_BYTE_COUNT */
    avail = pkt_len - RT2870_RXWI_SIZE;
    if (mpdu == 0 || mpdu > avail)
        mpdu = avail;
    out->frame = buf + RT2870_RX_FRAME_OFFSET;
    out->frame_len = mpdu;
    out->pkt_len = (uint16_t)pkt_len;
    out->rssi_raw = (uint8_t)(rxwi2 & 0xff);
    out->consumed = (RT2870_RXINFO_SIZE + pkt_len + 4 + 3) & ~(size_t)3;
    if (out->consumed > len)
        out->consumed = len;
    return 0;
}

#endif /* RT2870_SCAN_LOGIC_H */
