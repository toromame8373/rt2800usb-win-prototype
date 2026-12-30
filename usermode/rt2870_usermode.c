/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * WinUSB user-mode prototype for BUFFALO WLI-UC-G300N (RT2870F+RT2820),
 * USB\VID_0411&PID_00E8.
 *
 * Why user mode: a kernel WiFiCx driver needs Microsoft attestation
 * signing (EV cert) or test-signing mode. This app instead borrows
 * two already-signed components:
 *   - WinUSB (in-box, signed by Microsoft) for USB access. The device
 *     must be bound to WinUSB first, e.g. with Zadig. That replaces
 *     the vendor driver for this device only; no test mode needed.
 *   - Wintun (signed virtual adapter, wintun.dll supplied separately)
 *     so Windows sees a wired-style network adapter. Packet forwarding
 *     to/from the radio is NOT implemented yet (MLME/connect/datapath
 *     are future stages); only adapter creation/session skeleton here.
 *
 * Implemented: device enumeration, chip ID, EEPROM/MAC read, firmware
 * load (rt2870.bin supplied by the user, not bundled), MAC/BBP/RF
 * initialization, channel config, active scan (probe request TX +
 * beacon/probe-response RX display).
 *
 * v0.3.2 scan saw 0 networks: USB_DMA_CFG (RX/TX bulk enable) was
 * never written and WPDMA TX/RX DMA stayed disabled after firmware
 * load, so no frame could move over bulk pipes. v0.3.3 follows the
 * Linux rt2800usb_enable_radio() + rt2800_enable_radio() sequence:
 * init_registers, USB_DMA_CFG, BBP/RF init, antenna config,
 * WPDMA enable, then MAC TX/RX enable. v0.3.4: USB_DMA_CFG must
 * come after init_registers/DEVICE_MODE RESET (v0.3.3 wrote it
 * first after a PCI-only MCU_WAKEUP and the device stalled it),
 * and a stalled control pipe is reset before any retry.
 * Register sequences follow the kernel prototype in ../driver and
 * Linux rt2800usb/rt2800lib (GPL-2.0-or-later).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setupapi.h>
#include <winusb.h>
#include <usbiodef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "../host-test/fw_slice.h"
#include "../driver/scan_logic.h"

#define RT2870_VID 0x0411
#define RT2870_PID 0x00e8

/* rt2x00usb vendor requests */
#define USB_DEVICE_MODE   0x01
#define USB_SINGLE_WRITE  0x02
#define USB_SINGLE_READ   0x03
#define USB_MULTI_WRITE   0x06
#define USB_MULTI_READ    0x07
#define USB_EEPROM_READ   0x09
#define USB_MODE_FIRMWARE 0x08
#define USB_MODE_AUTORUN  0x11
#define USB_MODE_RESET    0x01

/* CSR registers */
#define MAC_CSR0        0x1000
#define MAC_SYS_CTRL    0x1004
#define MAC_ADDR_DW0    0x1008
#define MAC_ADDR_DW1    0x100c
#define MAC_BSSID_DW0   0x1010
#define MAC_BSSID_DW1   0x1014
#define BBP_CSR_CFG     0x101c
#define RF_CSR_CFG0     0x1020
/* H2M mailbox block is at 0x70xx on rt2800 (Linux rt2800.h).
 * v0.3.1 wrongly used 0x0408/0x040c (HOST_CMD_CSR area). */
#define H2M_MAILBOX_CSR 0x7010
#define H2M_MAILBOX_CID 0x7014
#define H2M_MAILBOX_STATUS 0x701c
#define H2M_INT_SRC     0x7024
#define H2M_BBP_AGENT   0x7028
#define HOST_CMD_CSR    0x0404
#define MCU_BOOT_SIGNAL 0x72
#define PBF_SYS_CTRL    0x0400
#define WPDMA_GLO_CFG   0x0208
#define AUTOWAKEUP_CFG  0x1208
#define RX_FILTER_CFG   0x1400
#define EFUSE_CTRL      0x0580
#define USB_DMA_CFG     0x02a0
#define US_CYC_CNT      0x02a4
#define PBF_CFG         0x0408
#define PBF_MAX_PCNT    0x040c
#define MAX_LEN_CFG     0x1018
#define MAC_STATUS_CFG  0x1200
#define PWR_PIN_CFG     0x1204
#define XIFS_TIME_CFG   0x1100
#define BKOFF_SLOT_CFG  0x1104
#define CH_TIME_CFG     0x110c
#define BCN_TIME_CFG    0x1114
#define TX_SW_CFG0      0x1330
#define TX_SW_CFG1      0x1334
#define TXOP_CTRL_CFG   0x1340
#define TX_RTS_CFG      0x1344
#define TX_TIMEOUT_CFG  0x1348
#define TX_RTY_CFG      0x134c
#define TX_LINK_CFG     0x1350
#define HT_FBK_CFG0     0x1354
#define HT_FBK_CFG1     0x1358
#define LG_FBK_CFG0     0x135c
#define LG_FBK_CFG1     0x1360
#define CCK_PROT_CFG    0x1364
#define OFDM_PROT_CFG   0x1368
#define MM20_PROT_CFG   0x136c
#define MM40_PROT_CFG   0x1370
#define GF20_PROT_CFG   0x1374
#define GF40_PROT_CFG   0x1378
#define EXP_ACK_TIME    0x1380
#define AUTO_RSP_CFG    0x1404
#define LEGACY_BASIC_RATE 0x1408
#define HT_BASIC_RATE   0x140c
#define TXOP_HLDR_ET    0x1608
#define RX_STA_CNT0     0x1700
#define RX_STA_CNT1     0x1704
#define RX_STA_CNT2     0x1708
#define AMPDU_BA_WINSIZE 0x1040
#define MCU_WAKEUP      0x31
#define MCU_LED         0x50
#define MCU_LED_AG_CONF 0x52
#define MCU_LED_ACT_CONF 0x53
#define MCU_LED_POLARITY 0x54
#define LED_CFG         0x102c

typedef struct {
    HANDLE file;
    WINUSB_INTERFACE_HANDLE usb;
    UCHAR bulk_in;   /* pipe id, 0 = none */
    UCHAR bulk_out;
    uint16_t chipset, revision;
    uint8_t mac[6];
    uint8_t eeprom[512];
    int eeprom_valid;
    int radio_ready;
    int bulk_in_timeout_ok;
    int channel;
    int control_dead; /* control pipe halted beyond recovery */
    int tx_chain, rx_chain; /* from EEPROM NIC_CONF0 TXPATH/RXPATH */
    int ext_lna_bg;         /* EEPROM NIC_CONF1 external LNA 2.4G */
    int lna_gain;           /* EEPROM LNA BG gain */
    uint16_t probe_seq;
    char path[MAX_PATH];
} dev_t;

static void print_winerr(const char *what)
{
    DWORD e = GetLastError();
    char buf[256] = {0};
    FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   NULL, e, 0, buf, sizeof(buf) - 1, NULL);
    fprintf(stderr, "%s failed: error %lu %s", what, (unsigned long)e, buf);
    if (buf[0] && buf[strlen(buf) - 1] != '\n')
        fprintf(stderr, "\n");
}

/* ---------- device enumeration (WinUSB-bound USB devices) ---------- */

static int path_matches_vid_pid(const char *path)
{
    char needle[32];
    /* device interface paths look like
     * \\?\usb#vid_0411&pid_00e8#...#{guid} (case varies) */
    snprintf(needle, sizeof(needle), "vid_%04x&pid_%04x",
             RT2870_VID, RT2870_PID);
    size_t n = strlen(needle), i;
    for (i = 0; path[i]; i++) {
        size_t j;
        for (j = 0; j < n; j++) {
            char a = path[i + j], b = needle[j];
            if (!a)
                return 0;
            if (a >= 'A' && a <= 'Z') a += 32;
            if (a != b)
                break;
        }
        if (j == n)
            return 1;
    }
    return 0;
}

/* Enumerate USB device interfaces; with open_it, open the first
 * VID/PID match and WinUsb_Initialize it. Returns match count. */
static int enumerate(dev_t *dev, int open_it, int verbose)
{
    HDEVINFO set = SetupDiGetClassDevsA(&GUID_DEVINTERFACE_USB_DEVICE,
                                        NULL, NULL,
                                        DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA ifd;
    int matches = 0, idx;
    if (set == INVALID_HANDLE_VALUE) {
        print_winerr("SetupDiGetClassDevs");
        return -1;
    }
    memset(&ifd, 0, sizeof(ifd));
    ifd.cbSize = sizeof(ifd);
    for (idx = 0; SetupDiEnumDeviceInterfaces(
             set, NULL, &GUID_DEVINTERFACE_USB_DEVICE, idx, &ifd); idx++) {
        DWORD need = 0;
        SP_DEVICE_INTERFACE_DETAIL_DATA_A *detail;
        SetupDiGetDeviceInterfaceDetailA(set, &ifd, NULL, 0, &need, NULL);
        if (!need)
            continue;
        detail = malloc(need);
        if (!detail) {
            fprintf(stderr, "out of memory enumerating devices\n");
            SetupDiDestroyDeviceInfoList(set);
            return -1;
        }
        detail->cbSize = sizeof(*detail);
        if (SetupDiGetDeviceInterfaceDetailA(set, &ifd, detail, need,
                                             NULL, NULL) &&
            path_matches_vid_pid(detail->DevicePath)) {
            matches++;
            if (verbose)
                printf("found: %s\n", detail->DevicePath);
            if (open_it && !dev->usb) {
                HANDLE f = CreateFileA(detail->DevicePath,
                                       GENERIC_READ | GENERIC_WRITE,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE,
                                       NULL, OPEN_EXISTING,
                                       FILE_FLAG_OVERLAPPED, NULL);
                if (f == INVALID_HANDLE_VALUE) {
                    print_winerr("CreateFile(device)");
                } else if (!WinUsb_Initialize(f, &dev->usb)) {
                    print_winerr("WinUsb_Initialize "
                                 "(device not bound to WinUSB? see README)");
                    CloseHandle(f);
                } else {
                    dev->file = f;
                    snprintf(dev->path, sizeof(dev->path), "%s",
                             detail->DevicePath);
                }
            }
        }
        free(detail);
    }
    SetupDiDestroyDeviceInfoList(set);
    return matches;
}

static int query_pipes(dev_t *dev)
{
    USB_INTERFACE_DESCRIPTOR ifdesc;
    int i;
    if (!WinUsb_QueryInterfaceSettings(dev->usb, 0, &ifdesc)) {
        print_winerr("WinUsb_QueryInterfaceSettings");
        return -1;
    }
    printf("interface: class=%02x subclass=%02x protocol=%02x pipes=%u\n",
           ifdesc.bInterfaceClass, ifdesc.bInterfaceSubClass,
           ifdesc.bInterfaceProtocol, ifdesc.bNumEndpoints);
    for (i = 0; i < ifdesc.bNumEndpoints; i++) {
        WINUSB_PIPE_INFORMATION pipe;
        if (!WinUsb_QueryPipe(dev->usb, 0, (UCHAR)i, &pipe))
            continue;
        printf("  pipe %d: id=0x%02x type=%d maxpacket=%u interval=%u\n",
               i, pipe.PipeId, pipe.PipeType,
               pipe.MaximumPacketSize, pipe.Interval);
        if (pipe.PipeType == UsbdPipeTypeBulk) {
            if (pipe.PipeId & 0x80) {
                if (!dev->bulk_in) dev->bulk_in = pipe.PipeId;
            } else {
                if (!dev->bulk_out) dev->bulk_out = pipe.PipeId;
            }
        }
    }
    /* Control-transfer timeout: Linux uses 100ms for registers and
     * 1000ms for firmware/EEPROM. WinUSB default is far longer, so
     * a stalled vendor request surfaced only as error 121
     * (ERROR_SEM_TIMEOUT) with no stage info. PipeId 0 is the
     * default control pipe. Non-fatal if the policy is rejected. */
    {
        ULONG timeout = 1000;
        if (WinUsb_SetPipePolicy(dev->usb, 0, PIPE_TRANSFER_TIMEOUT,
                                 sizeof(timeout), &timeout))
            printf("control pipe timeout set to %lu ms\n",
                   (unsigned long)timeout);
        else
            print_winerr("WinUsb_SetPipePolicy(control timeout) "
                         "(continuing with default)");
    }
    /* Short pipe timeout so scan reads do not hang. */
    if (dev->bulk_in) {
        ULONG timeout = 120;
        if (WinUsb_SetPipePolicy(dev->usb, dev->bulk_in,
                                 PIPE_TRANSFER_TIMEOUT,
                                 sizeof(timeout), &timeout))
            dev->bulk_in_timeout_ok = 1;
        else
            print_winerr("WinUsb_SetPipePolicy(PIPE_TRANSFER_TIMEOUT)");
    }
    return 0;
}

/* ---------- vendor requests / registers ---------- */

/* One vendor request with stage diagnostics. NOTE the argument
 * order mirrors the USB setup packet: wValue=value, wIndex=index.
 * Linux rt2x00usb_vendor_request(dev, req, type, offset, value, ...)
 * passes usb_control_msg(..., value, offset, ...), i.e. the mode
 * goes in wValue and the register offset in wIndex. v0.3.1 swapped
 * them for USB_DEVICE_MODE (wValue=0, wIndex=8), which the device
 * does not answer as a firmware-start request.
 * Retries mirror Linux (usb_control_msg retried until timeout);
 * after a timeout the control pipe is reset before retrying. */
/* Clear a halted control pipe in stages: WinUsb_ResetPipe(0)
 * alone does not clear EP0 halt on WinUSB (v0.3.4: after one
 * stall every transfer failed with error 22). Then the standard
 * CLEAR_FEATURE(ENDPOINT_HALT) for EP0, then reopen the WinUSB
 * interface on the same file handle to drop host-side pipe
 * state. WinUSB has no device-reset API (that needs PnP
 * re-enumeration, i.e. replugging). */
static void clear_control_halt(dev_t *dev)
{
    WINUSB_SETUP_PACKET setup;
    ULONG done = 0;
    WINUSB_INTERFACE_HANDLE usb = NULL;
    WinUsb_ResetPipe(dev->usb, 0);
    memset(&setup, 0, sizeof(setup));
    setup.RequestType = 0x02; /* host-to-device, standard, endpoint */
    setup.Request = 0x01;     /* CLEAR_FEATURE */
    setup.Value = 0;          /* ENDPOINT_HALT */
    setup.Index = 0;          /* EP0 */
    setup.Length = 0;
    if (!WinUsb_ControlTransfer(dev->usb, setup, NULL, 0, &done, NULL))
        fprintf(stderr, "[diag] halt clear: CLEAR_FEATURE failed "
                        "error %lu\n", (unsigned long)GetLastError());
    WinUsb_Free(dev->usb);
    dev->usb = NULL;
    if (WinUsb_Initialize(dev->file, &usb)) {
        ULONG timeout = 1000;
        dev->usb = usb;
        WinUsb_SetPipePolicy(dev->usb, 0, PIPE_TRANSFER_TIMEOUT,
                             sizeof(timeout), &timeout);
        if (dev->bulk_in) {
            timeout = 120;
            if (WinUsb_SetPipePolicy(dev->usb, dev->bulk_in,
                                     PIPE_TRANSFER_TIMEOUT,
                                     sizeof(timeout), &timeout))
                dev->bulk_in_timeout_ok = 1;
        }
        fprintf(stderr, "[diag] halt clear: interface reopened\n");
    } else {
        fprintf(stderr, "[diag] halt clear: reopen failed error %lu; "
                        "replug the device\n",
                (unsigned long)GetLastError());
        dev->control_dead = 1;
    }
}

static int vendor_ex(dev_t *dev, int in, UCHAR req, USHORT value,
                     USHORT index, void *buf, ULONG len,
                     int attempts, const char *label)
{
    int attempt;
    DWORD last_err = 0;
    if (dev->control_dead || !dev->usb)
        return -1;
    for (attempt = 1; attempt <= attempts; attempt++) {
        WINUSB_SETUP_PACKET setup;
        ULONG done = 0;
        setup.RequestType = (UCHAR)((in ? 0x80 : 0x00) | 0x40);
        setup.Request = req;
        setup.Value = value;
        setup.Index = index;
        setup.Length = (USHORT)len;
        if (WinUsb_ControlTransfer(dev->usb, setup, buf, len,
                                   &done, NULL))
            return (int)done;
        last_err = GetLastError();
        if (attempt < attempts) {
            clear_control_halt(dev);
            if (dev->control_dead)
                break;
            Sleep(10);
        }
    }
    fprintf(stderr,
            "[diag] %s: vendor req=0x%02x dir=%s wValue=0x%04x "
            "wIndex=0x%04x len=%lu failed error %lu after %d attempt(s)\n",
            label ? label : "vendor", req, in ? "IN" : "OUT",
            value, index, (unsigned long)len,
            (unsigned long)last_err, attempts);
    if (last_err == 22) {
        /* Still halted after staged clear: latch so we fail fast
         * instead of flooding hundreds of error-22 lines. */
        dev->control_dead = 1;
        fprintf(stderr, "[diag] control pipe dead; replug the device\n");
    }
    return -1;
}

static int vendor(dev_t *dev, int in, UCHAR req, USHORT value,
                  USHORT index, void *buf, ULONG len)
{
    return vendor_ex(dev, in, req, value, index, buf, len, 3, NULL);
}

/* rt2800 register access uses USB_MULTI_READ/WRITE (Linux
 * rt2x00usb_register_read/write), not SINGLE_READ/WRITE (rt73-era).
 * SINGLE_READ happened to answer for MAC_CSR0 on the real device,
 * which masked this until firmware load. */
static int reg_read(dev_t *dev, USHORT addr, uint32_t *val)
{
    return vendor(dev, 1, USB_MULTI_READ, 0, addr, val, 4) == 4 ? 0 : -1;
}
static int reg_write(dev_t *dev, USHORT addr, uint32_t val)
{
    /* A short control transfer must not be treated as success:
     * the register would hold a partial / stale value. */
    return vendor(dev, 0, USB_MULTI_WRITE, 0, addr, &val, 4) == 4 ? 0 : -1;
}
static int reg_update(dev_t *dev, USHORT addr, uint32_t mask, uint32_t val)
{
    uint32_t reg;
    if (reg_read(dev, addr, &reg) != 0)
        return -1;
    return reg_write(dev, addr, (reg & ~mask) | (val & mask));
}

/* Read-modify-write one FIELD32-style field (mask + unshifted value). */
static int reg_field(dev_t *dev, USHORT addr, uint32_t mask, uint32_t val)
{
    uint32_t reg;
    int shift = 0;
    if (reg_read(dev, addr, &reg) != 0)
        return -1;
    while (mask && !(mask & 1u)) {
        mask >>= 1;
        shift++;
    }
    reg &= ~(mask << shift);
    reg |= (val & mask) << shift;
    return reg_write(dev, addr, reg);
}

/* Linux rt2800_mcu_request(): wait for mailbox OWNER==0, claim it
 * with token/args, then write the command to HOST_CMD_CSR.
 * Best-effort: log and continue if the MCU never releases it. */
static void mcu_request(dev_t *dev, UCHAR command, UCHAR token,
                        UCHAR arg0, UCHAR arg1)
{
    uint32_t reg = 0;
    int i;
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, H2M_MAILBOX_CSR, &reg) == 0 &&
            (reg & 0xff000000u) == 0)
            break;
        Sleep(1);
    }
    if (i == 100) {
        fprintf(stderr, "[diag] mcu cmd 0x%02x: mailbox OWNER never "
                        "released (0x%08x), skipping\n", command, reg);
        return;
    }
    /* OWNER=1, CMD_TOKEN, ARG1, ARG0 (rt2800.h field layout) */
    reg = 0x01000000u | ((uint32_t)token << 16) |
          ((uint32_t)arg1 << 8) | arg0;
    if (reg_write(dev, H2M_MAILBOX_CSR, reg) != 0 ||
        reg_write(dev, HOST_CMD_CSR, command) != 0)
        fprintf(stderr, "[diag] mcu cmd 0x%02x write failed\n", command);
    else
        printf("[diag] mcu cmd 0x%02x sent\n", command);
}

static int bbp_read(dev_t *dev, UCHAR reg, UCHAR *val)
{
    uint32_t csr;
    int i;
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, BBP_CSR_CFG, &csr) != 0)
            return -1;
        if (!(csr & 0x00020000))
            break;
        Sleep(1);
    }
    if (i == 100)
        return -1;
    /* BUSY | READ_CONTROL (0x00010000) | reg<<8, serial mode. */
    csr = ((uint32_t)reg << 8) | 0x00030000;
    if (reg_write(dev, BBP_CSR_CFG, csr) != 0)
        return -1;
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, BBP_CSR_CFG, &csr) != 0)
            return -1;
        if (!(csr & 0x00020000)) {
            *val = (UCHAR)(csr & 0xff);
            return 0;
        }
        Sleep(1);
    }
    return -1;
}

static int bbp_write(dev_t *dev, UCHAR reg, UCHAR val)
{
    uint32_t csr;
    int i;
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, BBP_CSR_CFG, &csr) != 0)
            return -1;
        if (!(csr & 0x00020000)) /* BBP_CSR_CFG_BUSY */
            break;
        Sleep(1);
    }
    if (i == 100) {
        fprintf(stderr, "BBP busy timeout (reg %u)\n", reg);
        return -1;
    }
    /* BUSY set, READ_CONTROL=0 (write). BBP_RW_MODE (0x00080000,
     * parallel) is PCI/SoC only in Linux rt2800lib; USB parts use
     * serial mode (bit clear). v0.3.0 wrongly set it. */
    csr = (uint32_t)val | ((uint32_t)reg << 8) | 0x00020000;
    return reg_write(dev, BBP_CSR_CFG, csr);
}

static int rf_write(dev_t *dev, uint32_t val)
{
    uint32_t csr;
    int i;
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, RF_CSR_CFG0, &csr) != 0)
            return -1;
        if (!(csr & 0x80000000)) /* RF_CSR_CFG0_BUSY */
            break;
        Sleep(1);
    }
    if (i == 100) {
        fprintf(stderr, "RF busy timeout\n");
        return -1;
    }
    return reg_write(dev, RF_CSR_CFG0, (val & 0x1fffffff) | 0x80000000);
}

static uint16_t eeprom_word(dev_t *dev, int word_off)
{
    return (uint16_t)(dev->eeprom[word_off * 2] |
                      (dev->eeprom[word_off * 2 + 1] << 8));
}

static int read_chip_eeprom(dev_t *dev)
{
    uint32_t csr0, efuse;
    if (reg_read(dev, MAC_CSR0, &csr0) != 0)
        return -1;
    dev->chipset = (uint16_t)(csr0 >> 16);
    dev->revision = (uint16_t)(csr0 & 0xffff);
    printf("chipset=0x%04x revision=0x%04x\n", dev->chipset, dev->revision);
    if (reg_read(dev, EFUSE_CTRL, &efuse) == 0 && (efuse & 0x80000000))
        printf("note: EFUSE present; EEPROM read may not work\n");
    if (vendor(dev, 1, USB_EEPROM_READ, 0, 0,
               dev->eeprom, sizeof(dev->eeprom)) !=
        (int)sizeof(dev->eeprom)) {
        fprintf(stderr, "EEPROM read failed or short\n");
        return -1;
    }
    dev->eeprom_valid = 1;
    {
        uint16_t nic0 = eeprom_word(dev, 0x1a); /* NIC_CONF0 */
        uint16_t nic1 = eeprom_word(dev, 0x1b); /* NIC_CONF1 */
        dev->rx_chain = nic0 & 0x000f;
        dev->tx_chain = (nic0 >> 4) & 0x000f;
        if (dev->rx_chain < 1 || dev->rx_chain > 3) dev->rx_chain = 2;
        if (dev->tx_chain < 1 || dev->tx_chain > 3) dev->tx_chain = 2;
        dev->ext_lna_bg = (nic1 & 0x0004) ? 1 : 0;
        dev->lna_gain = eeprom_word(dev, 0x22) & 0x00ff; /* LNA BG */
        printf("[diag] eeprom: tx_chain=%d rx_chain=%d rf_type=%u "
               "ext_lna_bg=%d lna_gain=%d freq_offset=%u\n",
               dev->tx_chain, dev->rx_chain, (nic0 >> 8) & 0x000f,
               dev->ext_lna_bg, dev->lna_gain,
               eeprom_word(dev, 0x1d) & 0x00ff);
    }
    memcpy(dev->mac, &dev->eeprom[4], 6);
    printf("MAC %02x:%02x:%02x:%02x:%02x:%02x\n",
           dev->mac[0], dev->mac[1], dev->mac[2],
           dev->mac[3], dev->mac[4], dev->mac[5]);
    return 0;
}

/* ---------- firmware (user-supplied rt2870.bin, not bundled) ---------- */

static uint8_t *load_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    uint8_t *buf;
    long n;
    *len = 0;
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 ||
        fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    if (n <= 0 || n > 1024 * 1024) {
        fclose(f);
        return NULL;
    }
    buf = malloc((size_t)n);
    if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        buf = NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return buf;
}

/* Default firmware search: --fw path, else rt2870.bin beside the exe,
 * else .\rt2870.bin. The blob is redistributable-but-not-GPL
 * (linux-firmware LICENCE.ralink-firmware); it is not bundled here. */
static uint8_t *find_firmware(const char *explicit_path, size_t *len,
                              char *used, size_t used_cap)
{
    char exe[MAX_PATH], cand[MAX_PATH], *slash;
    const char *paths[3];
    int i, npaths;
    DWORD exe_len;
    if (explicit_path) {
        /* An explicit --fw must not silently fall back to some
         * other firmware file when it cannot be read. */
        uint8_t *fw = load_file(explicit_path, len);
        if (fw)
            snprintf(used, used_cap, "%s", explicit_path);
        return fw;
    }
    cand[0] = 0;
    exe_len = GetModuleFileNameA(NULL, exe, sizeof(exe));
    if (exe_len > 0 && exe_len < sizeof(exe)) {
        snprintf(cand, sizeof(cand), "%s", exe);
        slash = strrchr(cand, '\\');
        if (slash)
            snprintf(slash + 1,
                     sizeof(cand) - (size_t)(slash + 1 - cand),
                     "rt2870.bin");
        else
            cand[0] = 0;
    }
    paths[0] = cand[0] ? cand : NULL;
    paths[1] = "rt2870.bin";
    npaths = 2;
    for (i = 0; i < npaths; i++) {
        uint8_t *fw;
        if (!paths[i])
            continue;
        fw = load_file(paths[i], len);
        if (fw) {
            snprintf(used, used_cap, "%s", paths[i]);
            return fw;
        }
    }
    return NULL;
}

static int disable_wpdma(dev_t *dev)
{
    uint32_t reg;
    if (reg_read(dev, WPDMA_GLO_CFG, &reg) != 0)
        return -1;
    reg &= ~(0x01u | 0x02u | 0x04u | 0x08u); /* TX/RX DMA + busy */
    reg |= 0x40u;                            /* TX_WRITEBACK_DONE */
    return reg_write(dev, WPDMA_GLO_CFG, reg);
}

/* Firmware sequence follows Linux rt2800_load_firmware() +
 * rt2800usb_write_firmware():
 *   AUTOWAKEUP_CFG=0, wait CSR ready, disable WPDMA,
 *   autorun detect (DEVICE_MODE IN wValue=0x11); if not autorun,
 *   MULTI_WRITE image in 64-byte chunks to 0x3000,
 *   MAILBOX_CID=~0, MAILBOX_STATUS=~0,
 *   DEVICE_MODE OUT wValue=USB_MODE_FIRMWARE(8) wIndex=0,
 *   sleep 10ms, MAILBOX_CSR=0, wait PBF ready, disable WPDMA,
 *   BBP_AGENT=0, MAILBOX_CSR=0, INT_SRC=0, MCU_BOOT_SIGNAL. */
static int load_firmware(dev_t *dev, const uint8_t *fw, size_t fw_len)
{
    size_t off = 0, len = 0, done = 0;
    uint32_t reg = 0, fw_mode = 0;
    int i, autorun = 0;
    DWORD t0 = GetTickCount();
    if (rt2870_fw_slice(dev->chipset, fw_len, &off, &len) != 0) {
        fprintf(stderr, "firmware size %zu not usable for chipset "
                        "0x%04x (need rt2870.bin 8192 bytes)\n",
                fw_len, dev->chipset);
        return -1;
    }
    printf("[diag] fw: chipset=0x%04x slice off=%zu len=%zu base=0x%x\n",
           dev->chipset, off, len, RT2870_FW_IMAGE_BASE);
    if (reg_write(dev, AUTOWAKEUP_CFG, 0) != 0) {
        fprintf(stderr, "[diag] fw: AUTOWAKEUP_CFG write failed\n");
        return -1;
    }
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, MAC_CSR0, &reg) == 0 &&
            reg != 0 && reg != 0xffffffff)
            break;
        Sleep(1);
    }
    if (i == 100) {
        fprintf(stderr, "MAC_CSR0 not ready (0x%08x); "
                        "not uploading firmware\n", reg);
        return -1;
    }
    printf("[diag] fw: MAC_CSR0=0x%08x ready\n", reg);
    if (disable_wpdma(dev) != 0) {
        fprintf(stderr, "[diag] fw: disable WPDMA failed\n");
        return -1;
    }
    if (vendor_ex(dev, 1, USB_DEVICE_MODE, USB_MODE_AUTORUN, 0,
                  &fw_mode, 4, 3, "fw autorun-detect") == 4) {
        autorun = ((fw_mode & 0x3) == 2);
        printf("[diag] fw: autorun detect fw_mode=0x%08x autorun=%d\n",
               fw_mode, autorun);
    } else {
        fprintf(stderr, "[diag] fw: autorun detect failed; "
                        "continuing with upload\n");
    }
    if (!autorun) {
        while (done < len) {
            ULONG chunk = (ULONG)((len - done > 64) ? 64 : (len - done));
            if (vendor_ex(dev, 0, USB_MULTI_WRITE, 0,
                          (USHORT)(RT2870_FW_IMAGE_BASE + done),
                          (void *)(fw + off + done), chunk,
                          3, "fw multiwrite") != (int)chunk) {
                fprintf(stderr, "firmware write failed or short "
                                "at %zu/%zu\n", done, len);
                return -1;
            }
            done += chunk;
            if (done % 1024 == 0 || done == len)
                printf("[diag] fw: wrote %zu/%zu bytes (%lu ms)\n",
                       done, len,
                       (unsigned long)(GetTickCount() - t0));
        }
    } else {
        printf("firmware loading not required - NIC in AutoRun mode\n");
    }
    if (reg_write(dev, H2M_MAILBOX_CID, 0xffffffff) != 0 ||
        reg_write(dev, H2M_MAILBOX_STATUS, 0xffffffff) != 0) {
        fprintf(stderr, "[diag] fw: mailbox CID/STATUS write failed\n");
        return -1;
    }
    if (vendor_ex(dev, 0, USB_DEVICE_MODE, USB_MODE_FIRMWARE, 0,
                  NULL, 0, 3, "fw device-mode") != 0) {
        fprintf(stderr, "[diag] fw: DEVICE_MODE(FIRMWARE) failed\n");
        return -1;
    }
    Sleep(10);
    if (reg_write(dev, H2M_MAILBOX_CSR, 0) != 0)
        return -1;
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, PBF_SYS_CTRL, &reg) == 0 && (reg & 0x80))
            break;
        Sleep(1);
    }
    if (i == 100) {
        fprintf(stderr, "[diag] fw: PBF_SYS_CTRL not ready "
                        "(0x%08x)\n", reg);
        return -1;
    }
    printf("[diag] fw: PBF_SYS_CTRL=0x%08x ready\n", reg);
    if (disable_wpdma(dev) != 0 ||
        reg_write(dev, H2M_BBP_AGENT, 0) != 0 ||
        reg_write(dev, H2M_MAILBOX_CSR, 0) != 0 ||
        reg_write(dev, H2M_INT_SRC, 0) != 0) {
        fprintf(stderr, "[diag] fw: post-load mailbox init failed\n");
        return -1;
    }
    /* MCU_BOOT_SIGNAL via mailbox: wait OWNER==0, claim it, then
     * write the command to HOST_CMD_CSR. Non-fatal if the MCU
     * never releases the mailbox (log and continue to radio init,
     * which will surface any real problem). */
    for (i = 0; i < 100; i++) {
        if (reg_read(dev, H2M_MAILBOX_CSR, &reg) == 0 &&
            (reg & 0xff000000u) == 0)
            break;
        Sleep(1);
    }
    if (i < 100) {
        reg = (reg & 0x00ffffffu) | 0x01000000u; /* OWNER=1 */
        if (reg_write(dev, H2M_MAILBOX_CSR, reg) != 0 ||
            reg_write(dev, HOST_CMD_CSR, MCU_BOOT_SIGNAL) != 0)
            fprintf(stderr, "[diag] fw: MCU_BOOT_SIGNAL write failed\n");
        else
            printf("[diag] fw: MCU_BOOT_SIGNAL sent\n");
    } else {
        fprintf(stderr, "[diag] fw: mailbox OWNER never released "
                        "(0x%08x); skipping MCU_BOOT_SIGNAL\n", reg);
    }
    Sleep(1);
    printf("firmware loaded (%zu bytes at 0x%x), MCU started "
           "(%lu ms)\n", len, RT2870_FW_IMAGE_BASE,
           (unsigned long)(GetTickCount() - t0));
    return 0;
}

/* ---------- radio init / channel (ported from kernel prototype) ---------- */

static const struct { uint32_t rf1, rf2, rf3, rf4; } rf_table[14] = {
    { 0x18402ecc, 0x184c0786, 0x1816b455, 0x1800510b },
    { 0x18402ecc, 0x184c0786, 0x18168a55, 0x1800519f },
    { 0x18402ecc, 0x184c078a, 0x18168a55, 0x1800518b },
    { 0x18402ecc, 0x184c078a, 0x18168a55, 0x1800519f },
    { 0x18402ecc, 0x184c078e, 0x18168a55, 0x1800518b },
    { 0x18402ecc, 0x184c078e, 0x18168a55, 0x1800519f },
    { 0x18402ecc, 0x184c0792, 0x18168a55, 0x1800518b },
    { 0x18402ecc, 0x184c0792, 0x18168a55, 0x1800519f },
    { 0x18402ecc, 0x184c0796, 0x18168a55, 0x1800518b },
    { 0x18402ecc, 0x184c0796, 0x18168a55, 0x1800519f },
    { 0x18402ecc, 0x184c079a, 0x18168a55, 0x1800518b },
    { 0x18402ecc, 0x184c079a, 0x18168a55, 0x1800519f },
    { 0x18402ecc, 0x184c079e, 0x18168a55, 0x1800518b },
    { 0x18402ecc, 0x184c07a2, 0x18168a55, 0x18005193 },
};

static int config_channel(dev_t *dev, int channel)
{
    uint32_t rf1, rf2, rf3, rf4;
    int round;
    if (channel < 1 || channel > 14)
        return -1;
    rf1 = rf_table[channel - 1].rf1;
    rf2 = rf_table[channel - 1].rf2;
    rf3 = rf_table[channel - 1].rf3;
    rf4 = rf_table[channel - 1].rf4;
    if (dev->eeprom_valid) {
        /* EEPROM_FREQ_OFFSET is the low byte; RF4_FREQ_OFFSET field
         * is 6 bits at <<15 (Linux rt2800_config_channel_rf2xxx). */
        uint16_t freq = eeprom_word(dev, 0x1d) & 0x00ff;
        unsigned pwr1 = dev->eeprom[0x52 + channel - 1];
        unsigned pwr2 = dev->eeprom[0x60 + channel - 1];
        if (pwr1 > 31) pwr1 = 31;
        if (pwr2 > 31) pwr2 = 31;
        rf4 = (rf4 & ~0x001f8000u) | (((uint32_t)freq & 0x3f) << 15);
        rf3 = (rf3 & ~0x00003e00u) | ((uint32_t)pwr1 << 9);
        rf4 = (rf4 & ~0x000007c0u) | ((uint32_t)pwr2 << 6);
    }
    /* RF2 antenna chain bits (Linux rt2800_config_channel_rf2xxx):
     * single-chain parts must disable the unused chain explicitly. */
    if (dev->tx_chain == 1)
        rf2 |= 0x00004000u; /* RF2_ANTENNA_TX1 */
    if (dev->rx_chain == 1)
        rf2 |= 0x00020040u; /* RF2_ANTENNA_RX1 | RX2 */
    else if (dev->rx_chain == 2)
        rf2 |= 0x00000040u; /* RF2_ANTENNA_RX2 */
    rf4 &= ~0x00200000u; /* HT20 */
    for (round = 0; round < 3; round++) {
        uint32_t rf3v = (round == 1) ? (rf3 | 0x4) : (rf3 & ~0x4u);
        if (rf_write(dev, rf1) || rf_write(dev, rf2) ||
            rf_write(dev, rf3v) || rf_write(dev, rf4))
            return -1;
        Sleep(1);
    }
    /* BBP channel tuning (Linux rt2800_config_channel, 2.4 GHz):
     * RX filter gain from LNA, AGC / VGA settings. */
    {
        int gain = 0x37 - dev->lna_gain;
        if (bbp_write(dev, 62, (UCHAR)gain) ||
            bbp_write(dev, 63, (UCHAR)gain) ||
            bbp_write(dev, 64, (UCHAR)gain) ||
            bbp_write(dev, 86, 0x00))
            return -1;
        if (dev->ext_lna_bg) {
            if (bbp_write(dev, 82, 0x62) || bbp_write(dev, 82, 0x62) ||
                bbp_write(dev, 75, 0x46))
                return -1;
        } else {
            if (bbp_write(dev, 82, 0x84) || bbp_write(dev, 75, 0x50))
                return -1;
        }
    }
    dev->channel = channel;
    Sleep(2);
    return 0;
}

/* MAC register init, subset of Linux rt2800_init_registers() for
 * RT2860/USB (WCID/IVEIV/beacon table clearing omitted: not needed
 * for scan/probe, shared-key modes are cleared). */
static int init_registers(dev_t *dev)
{
    uint32_t reg;
    int i;
    /* rt2800usb_init_registers(): reset CSR/BBP via DEVICE_MODE. */
    if (reg_read(dev, PBF_SYS_CTRL, &reg) != 0)
        return -1;
    if (reg_write(dev, PBF_SYS_CTRL, reg & ~0x00002000u) ||
        reg_write(dev, MAC_SYS_CTRL, 0x00000003) || /* RESET_CSR|BBP */
        vendor_ex(dev, 0, USB_DEVICE_MODE, USB_MODE_RESET, 0,
                  NULL, 0, 3, "device-mode reset") != 0 ||
        reg_write(dev, MAC_SYS_CTRL, 0))
        return -1;

    if (reg_write(dev, LEGACY_BASIC_RATE, 0x0000013f) ||
        reg_write(dev, HT_BASIC_RATE, 0x00008003) ||
        reg_write(dev, MAC_SYS_CTRL, 0))
        return -1;
    /* BCN_TIME_CFG: interval 1600, TSF/tbtt/beacon-gen off */
    if (reg_field(dev, BCN_TIME_CFG, 0xffff, 1600) ||
        reg_field(dev, BCN_TIME_CFG, 0x001f0000, 0) ||
        reg_field(dev, BCN_TIME_CFG, 0xf0000000, 0))
        return -1;
    /* RX filter for scanning (monitoring): accept broadcast,
     * multicast and frames not addressed to us (beacons/probe
     * responses), drop CRC/PHY/version errors and duplicates and
     * control frames. Linux rt2800_config_filter() equivalent. */
    if (reg_write(dev, RX_FILTER_CFG,
                  0x00000001 | 0x00000002 | 0x00000010 | 0x00000080 |
                  0x00000100 | 0x00000200 | 0x00000400 | 0x00000800 |
                  0x00001000 | 0x00002000 | 0x00008000 | 0x00010000))
        return -1;
    if (reg_field(dev, BKOFF_SLOT_CFG, 0x000000ff, 9) ||
        reg_field(dev, BKOFF_SLOT_CFG, 0x0000ff00, 2))
        return -1;
    /* RT2860 falls in the else branch of TX_SW_CFG selection. */
    if (reg_write(dev, TX_SW_CFG0, 0x00000000) ||
        reg_write(dev, TX_SW_CFG1, 0x00080606))
        return -1;
    if (reg_field(dev, TX_LINK_CFG, 0x000000ff, 32) ||
        reg_field(dev, TX_LINK_CFG, 0x00000f00, 0) ||
        reg_field(dev, TX_LINK_CFG, 0x00001000, 1) || /* CF_ACK_EN */
        reg_field(dev, TX_LINK_CFG, 0xffff0000, 0))
        return -1;
    if (reg_field(dev, TX_TIMEOUT_CFG, 0x000000f0, 9) ||
        reg_field(dev, TX_TIMEOUT_CFG, 0x0000ff00, 32) ||
        reg_field(dev, TX_TIMEOUT_CFG, 0x00ff0000, 10))
        return -1;
    /* MAX_LEN_CFG: MAX_MPDU=AGGREGATION_SIZE(3840), MAX_PSDU=3 (USB),
     * MIN_PSDU=MIN_MPDU=10 */
    if (reg_field(dev, MAX_LEN_CFG, 0x00000fff, 3840) ||
        reg_field(dev, MAX_LEN_CFG, 0x00003000, 3) ||
        reg_field(dev, MAX_LEN_CFG, 0x0000c000, 10) ||
        reg_field(dev, MAX_LEN_CFG, 0x000f0000, 10))
        return -1;
    /* LED_CFG: on 70, off 30, slow-blink 3, R/G/Y mode 3, polar 1 */
    if (reg_write(dev, LED_CFG, 70 | (30u << 8) | (3u << 16) |
                  (3u << 24) | (3u << 26) | (3u << 28) | (1u << 30)))
        return -1;
    if (reg_write(dev, PBF_MAX_PCNT, 0x1f3fbf9f))
        return -1;
    if (reg_field(dev, TX_RTY_CFG, 0x000000ff, 2) ||
        reg_field(dev, TX_RTY_CFG, 0x0000ff00, 2) ||
        reg_field(dev, TX_RTY_CFG, 0x0fff0000, 2000) ||
        reg_field(dev, TX_RTY_CFG, 0x70000000, 0x4)) /* AUTO_FB */
        return -1;
    if (reg_field(dev, AUTO_RSP_CFG, 0x000000ff, 0x07))
        return -1;
    /* Protection configs (CCK/OFDM/MM20/MM40/GF20/GF40) */
    {
        static const struct { USHORT addr; uint32_t rate, ctrl, allow; }
        prot[] = {
            { CCK_PROT_CFG,  3,      0, 0x17 },
            { OFDM_PROT_CFG, 3,      0, 0x17 },
            { MM20_PROT_CFG, 0x4004, 1, 0x16 },
            { MM40_PROT_CFG, 0x4084, 1, 0x3e },
            { GF20_PROT_CFG, 0x4004, 1, 0x16 },
            { GF40_PROT_CFG, 0x4084, 1, 0x3e },
        };
        size_t k;
        for (k = 0; k < sizeof(prot) / sizeof(prot[0]); k++) {
            if (reg_field(dev, prot[k].addr, 0x0000ffff, prot[k].rate) ||
                reg_field(dev, prot[k].addr, 0x00030000, prot[k].ctrl) ||
                reg_field(dev, prot[k].addr, 0x00040000, 1) ||
                reg_field(dev, prot[k].addr, 0x03f00000, prot[k].allow) ||
                reg_field(dev, prot[k].addr, 0x04000000, 0))
                return -1;
        }
    }
    /* USB PBF + WPDMA burst size (DMA itself enabled later) */
    if (reg_write(dev, PBF_CFG, 0x00f40006))
        return -1;
    if (reg_read(dev, WPDMA_GLO_CFG, &reg) != 0)
        return -1;
    reg &= ~(0x01u | 0x02u | 0x04u | 0x08u | 0x40u | 0x80u |
             0xff00u | 0xffff0000u);
    reg |= 0x30u; /* WP_DMA_BURST_SIZE=3 */
    if (reg_write(dev, WPDMA_GLO_CFG, reg))
        return -1;
    if (reg_field(dev, TXOP_CTRL_CFG, 0x000000ff, 0x3f) ||
        reg_field(dev, TXOP_CTRL_CFG, 0x0000ff00, 88) ||
        reg_field(dev, TXOP_CTRL_CFG, 0x000f0000, 0) ||
        reg_write(dev, TXOP_HLDR_ET, 0x00000002))
        return -1;
    if (reg_field(dev, TX_RTS_CFG, 0x000000ff, 7) ||
        reg_field(dev, TX_RTS_CFG, 0x00ffff00, 2347) ||
        reg_field(dev, TX_RTS_CFG, 0x01000000, 1) ||
        reg_write(dev, EXP_ACK_TIME, 0x002400ca))
        return -1;
    if (reg_field(dev, XIFS_TIME_CFG, 0x000000ff, 16) ||
        reg_field(dev, XIFS_TIME_CFG, 0x0000ff00, 16) ||
        reg_field(dev, XIFS_TIME_CFG, 0x000f0000, 4) ||
        reg_field(dev, XIFS_TIME_CFG, 0x1ff00000, 314) ||
        reg_field(dev, XIFS_TIME_CFG, 0x20000000, 1) ||
        reg_write(dev, PWR_PIN_CFG, 0x00000003))
        return -1;
    for (i = 0; i < 4; i++) /* SHARED_KEY_MODE_ENTRY(i) = 0x1030+i*4? */
        if (reg_write(dev, (USHORT)(0x7000 + i * 4), 0) /* SHARED_KEY_MODE */)
            return -1;
    if (reg_field(dev, US_CYC_CNT, 0x000000ff, 30))
        return -1;
    /* Fallback rate tables: packed nibbles per MCS */
    if (reg_write(dev, HT_FBK_CFG0, 0x65432100) ||
        reg_write(dev, HT_FBK_CFG1, 0xedca9888) ||
        reg_write(dev, LG_FBK_CFG0, 0xedca9888) ||
        reg_write(dev, LG_FBK_CFG1, 0x00002100))
        return -1;
    if (reg_field(dev, AMPDU_BA_WINSIZE, 0x0000003f, 0))
        return -1;
    /* Clear error counters (clear-on-read) */
    (void)reg_read(dev, RX_STA_CNT0, &reg);
    (void)reg_read(dev, RX_STA_CNT1, &reg);
    (void)reg_read(dev, RX_STA_CNT2, &reg);
    if (reg_field(dev, CH_TIME_CFG, 0x0000001f, 0x1f))
        return -1;
    printf("[diag] init_registers done\n");
    return 0;
}

/* BBP1/BBP3 antenna chain config (Linux rt2800_config_ant). */
static int config_ant(dev_t *dev)
{
    UCHAR r1, r3;
    if (bbp_read(dev, 1, &r1) != 0 || bbp_read(dev, 3, &r3) != 0) {
        fprintf(stderr, "[diag] BBP1/3 read failed\n");
        return -1;
    }
    r1 = (UCHAR)((r1 & ~0x18) |
                 ((dev->tx_chain == 1 ? 0 : 2) << 3));
    r3 = (UCHAR)((r3 & ~0x18) |
                 ((dev->rx_chain == 1 ? 0 :
                   dev->rx_chain == 2 ? 1 : 2) << 3));
    if (bbp_write(dev, 3, r3) || bbp_write(dev, 1, r1))
        return -1;
    printf("[diag] config_ant: BBP1=0x%02x BBP3=0x%02x\n", r1, r3);
    return 0;
}

/* USB_DMA_CFG (0x02a0) via USB_MULTI_WRITE, wValue=0/wIndex=addr,
 * exactly as Linux rt2x00usb_register_write(). Read old value and
 * read back for diag so a stall is distinguishable from a silently
 * ignored write. Returns 1 on success. */
static int write_usb_dma_cfg(dev_t *dev, const char *stage)
{
    uint32_t old = 0, base, reg, back = 0;
    /* RX_BULK_AGG_LIMIT: Linux computes
     * ((rx_limit 128 * DATA_FRAME_SIZE 2432) / 1024) - 3 = 45.
     * v0.3.4 used AGGREGATION_SIZE 3840 and got 221, far over the
     * PBF budget; the device stalled the write. Aggregation off,
     * timeout 128. Written in two stages (base fields, then bulk
     * enable bits) so a stall shows which stage it was. */
    base = 128 | (45u << 8);
    reg = base | 0x00400000u /* RX_BULK_EN */ | 0x00800000u /* TX_BULK_EN */;
    if (reg_read(dev, USB_DMA_CFG, &old) == 0)
        printf("[diag] USB_DMA_CFG old=0x%08x (%s)\n", old, stage);
    else
        fprintf(stderr, "[diag] USB_DMA_CFG read failed (%s)\n", stage);
    if (reg_write(dev, USB_DMA_CFG, base) != 0) {
        fprintf(stderr, "[diag] USB_DMA_CFG base write failed (%s)\n",
                stage);
        return 0;
    }
    printf("[diag] USB_DMA_CFG base=0x%08x written (%s)\n", base, stage);
    if (reg_write(dev, USB_DMA_CFG, reg) != 0) {
        fprintf(stderr, "[diag] USB_DMA_CFG bulk-enable write "
                        "failed (%s)\n", stage);
        return 0;
    }
    if (reg_read(dev, USB_DMA_CFG, &back) == 0)
        printf("[diag] USB_DMA_CFG=0x%08x readback=0x%08x (%s)\n",
               reg, back, stage);
    else
        printf("[diag] USB_DMA_CFG=0x%08x written, readback failed (%s)\n",
               reg, stage);
    return 1;
}

static int enable_radio(dev_t *dev)
{
    /* rt2800_init_bbp_28xx; revision >= RT2860D (0x0101) values
     * differ for BBP69/73/84. This device reports rev 0x0103. */
    int rev_d = dev->revision >= 0x0101;
    const struct { UCHAR reg, val; } bbp[] = {
        { 65, 0x2c }, { 66, 0x38 },
        { 69, (UCHAR)(rev_d ? 0x16 : 0x12) },
        { 73, (UCHAR)(rev_d ? 0x12 : 0x10) },
        { 70, 0x0a }, { 81, 0x37 }, { 82, 0x62 }, { 83, 0x6a },
        { 84, (UCHAR)(rev_d ? 0x19 : 0x99) },
        { 86, 0x00 }, { 91, 0x04 }, { 92, 0x00 },
        { 103, 0x00 }, { 105, 0x05 }, { 106, 0x35 },
    };
    size_t i;
    uint32_t dw0, dw1, reg = 0;
    int tries, usb_dma_ok = 0;

    /* Linux lifecycle: init_registers (incl. DEVICE_MODE RESET)
     * runs at probe time, before enable_radio writes USB_DMA_CFG.
     * v0.3.3 wrote USB_DMA_CFG first, right after MCU_WAKEUP, and
     * the device stalled it (error 31, then 22 on halted-pipe
     * retries). MCU_WAKEUP is PCI-only in Linux (rt2800pci
     * STATE_AWAKE); rt2800usb RADIO_ON goes straight to
     * enable_radio, so it is not sent here. */
    if (init_registers(dev) != 0)
        return -1;

    /* rt2800usb_enable_radio(): wait_wpdma_ready, then USB bulk
     * DMA enable. Without RX_BULK_EN/TX_BULK_EN no frame moves
     * over the bulk pipes (v0.3.2: 0 networks). Aggregation off,
     * timeout 128, limit field masked to 8 bits as in Linux. */
    for (tries = 0; tries < 100; tries++) {
        if (reg_read(dev, WPDMA_GLO_CFG, &reg) == 0 &&
            !(reg & 0x02u) && !(reg & 0x08u)) /* TX/RX_DMA_BUSY */
            break;
        Sleep(10);
    }
    printf("[diag] WPDMA_GLO_CFG=0x%08x after %d tries\n", reg, tries);
    usb_dma_ok = write_usb_dma_cfg(dev, "enable_radio");
    if (!usb_dma_ok)
        fprintf(stderr, "[diag] USB_DMA_CFG write failed; "
                        "continuing, will retry before RX enable\n");

    /* Wait BBP/RF ready (MAC_STATUS_CFG BBP_RF_BUSY clear). */
    for (tries = 0; tries < 100; tries++) {
        if (reg_read(dev, MAC_STATUS_CFG, &reg) == 0 && !(reg & 0x3))
            break;
        Sleep(1);
    }
    if (tries == 100)
        fprintf(stderr, "[diag] BBP/RF busy timeout (0x%08x), "
                        "continuing\n", reg);

    if (reg_write(dev, H2M_BBP_AGENT, 0) ||
        reg_write(dev, H2M_MAILBOX_CSR, 0) ||
        reg_write(dev, H2M_INT_SRC, 0))
        return -1;
    mcu_request(dev, MCU_BOOT_SIGNAL, 0, 0, 0);
    Sleep(1);

    /* wait_bbp_ready: BBP0 must read back sane. */
    {
        UCHAR v = 0;
        for (tries = 0; tries < 100; tries++) {
            if (bbp_read(dev, 0, &v) == 0 && v != 0xff && v != 0x00)
                break;
            Sleep(1);
        }
        printf("[diag] BBP0=0x%02x after %d tries\n", v, tries);
        if (tries == 100) {
            fprintf(stderr, "BBP not ready\n");
            return -1;
        }
    }

    for (i = 0; i < sizeof(bbp) / sizeof(bbp[0]); i++)
        if (bbp_write(dev, bbp[i].reg, bbp[i].val) != 0)
            return -1;
    if (dev->eeprom_valid) {
        int w;
        for (w = 0x78; w < 0x88; w++) {
            uint16_t entry = eeprom_word(dev, w);
            if (entry == 0xffff || entry == 0x0000)
                continue;
            if (bbp_write(dev, (UCHAR)(entry >> 8),
                          (UCHAR)(entry & 0xff)) != 0)
                return -1;
        }
    }
    if (config_ant(dev) != 0)
        return -1;

    memcpy(&dw0, dev->mac, 4);
    dw1 = (uint32_t)dev->mac[4] | ((uint32_t)dev->mac[5] << 8) |
          0x00ff0000u;
    if (reg_write(dev, MAC_ADDR_DW0, dw0) ||
        reg_write(dev, MAC_ADDR_DW1, dw1) ||
        reg_write(dev, MAC_BSSID_DW0, 0xffffffff) ||
        reg_write(dev, MAC_BSSID_DW1, 0x0000ffff))
        return -1;

    /* Enable TX, then WPDMA TX/RX DMA, then RX
     * (Linux rt2800_enable_radio tail). WPDMA DMA was disabled
     * during firmware load and never re-enabled in v0.3.2. */
    if (reg_update(dev, MAC_SYS_CTRL, 0x0c, 0x04) != 0)
        return -1;
    Sleep(1);
    if (reg_read(dev, WPDMA_GLO_CFG, &reg) != 0)
        return -1;
    reg |= 0x01u /* ENABLE_TX_DMA */ | 0x04u /* ENABLE_RX_DMA */ |
           0x40u /* TX_WRITEBACK_DONE */;
    if (reg_write(dev, WPDMA_GLO_CFG, reg) != 0)
        return -1;
    printf("[diag] WPDMA_GLO_CFG=0x%08x\n", reg);
    if (!usb_dma_ok) {
        usb_dma_ok = write_usb_dma_cfg(dev, "retry-before-rx");
        if (!usb_dma_ok)
            fprintf(stderr, "[diag] USB_DMA_CFG still failing; "
                            "bulk RX/TX likely dead, scan continues "
                            "for diag counters\n");
    }
    if (reg_update(dev, MAC_SYS_CTRL, 0x0c, 0x0c) != 0)
        return -1;
    dev->radio_ready = 1;
    /* LED configuration from EEPROM (Linux rt2800_enable_radio) */
    if (dev->eeprom_valid) {
        uint16_t w;
        w = eeprom_word(dev, 0x1e); /* LED_AG_CONF */
        mcu_request(dev, MCU_LED_AG_CONF, 0xff,
                    (UCHAR)(w & 0xff), (UCHAR)(w >> 8));
        w = eeprom_word(dev, 0x1f); /* LED_ACT_CONF */
        mcu_request(dev, MCU_LED_ACT_CONF, 0xff,
                    (UCHAR)(w & 0xff), (UCHAR)(w >> 8));
        w = eeprom_word(dev, 0x20); /* LED_POLARITY */
        mcu_request(dev, MCU_LED_POLARITY, 0xff,
                    (UCHAR)(w & 0xff), (UCHAR)(w >> 8));
    }
    printf("radio enabled (MAC/BBP init done)\n");
    return 0;
}

/* LED steady on/off. Bug history: v0.3.3-0.3.5 sent the Linux
 * ASSOC-mode values (on=0x60, off=0x00). 0x60 is "associated on
 * 2.4 GHz" mode where the MCU blinks the LED with activity, and
 * Linux assoc-off is 0x20 (radio-on), so "on" blinked and "off"
 * did not reliably turn it off. Steady control uses the RADIO
 * values (on=0x20, off=0x00, Linux rt2800_brightness_set) plus
 * LED_CFG color modes (3=always on, 0=off) so no autonomous
 * MCU/LED_CFG blinking remains. Blink toggles this. */
static void led_set(dev_t *dev, int on)
{
    UCHAR ledmode = 0;
    uint32_t led_cfg;
    if (dev->eeprom_valid)
        ledmode = (UCHAR)((eeprom_word(dev, 0x1d) >> 8) & 0x7f);
    /* LED_CFG: on/off periods + slow-blink kept, R/G/Y modes set
     * to always-on or off, polarity from EEPROM LED word. */
    led_cfg = 70 | (30u << 8) | (3u << 16) |
              (on ? ((3u << 24) | (3u << 26) | (3u << 28)) : 0);
    if (dev->eeprom_valid &&
        (eeprom_word(dev, 0x20) & 0x0004)) /* POLARITY_ACT */
        led_cfg |= (1u << 30);
    else if (!dev->eeprom_valid)
        led_cfg |= (1u << 30);
    if (reg_write(dev, LED_CFG, led_cfg) != 0)
        fprintf(stderr, "[diag] LED_CFG write failed\n");
    mcu_request(dev, MCU_LED, 0xff, ledmode, on ? 0x20 : 0x00);
    printf("[diag] LED %s (ledmode=0x%02x, LED_CFG=0x%08x)\n",
           on ? "on" : "off", ledmode, led_cfg);
}

/* ---------- active scan: probe TX + RX display ---------- */

#define MAX_BSS 64
static rt2870_bss_entry bss_list[MAX_BSS];
static int bss_count;

static void record_bss(const rt2870_bss_entry *e, int rx_channel)
{
    int i;
    for (i = 0; i < bss_count; i++)
        if (memcmp(bss_list[i].bssid, e->bssid, 6) == 0) {
            uint8_t old_channel = bss_list[i].channel;
            bss_list[i] = *e;
            if (!bss_list[i].channel)
                bss_list[i].channel = old_channel ? old_channel
                                                  : (uint8_t)rx_channel;
            return;
        }
    if (bss_count < MAX_BSS) {
        bss_list[bss_count] = *e;
        if (!bss_list[bss_count].channel)
            bss_list[bss_count].channel = (uint8_t)rx_channel;
        bss_count++;
    }
}


static void print_bss(void)
{
    int i;
    printf("\n%-4s %-33s %-18s %s\n", "ch", "SSID", "BSSID", "security");
    for (i = 0; i < bss_count; i++) {
        rt2870_bss_entry *e = &bss_list[i];
        char ssid[RT2870_SSID_MAX + 1];
        memcpy(ssid, e->ssid, e->ssid_len);
        ssid[e->ssid_len] = 0;
        {
            int j;
            for (j = 0; j < e->ssid_len; j++)
                if ((unsigned char)ssid[j] < 0x20 ||
                    (unsigned char)ssid[j] == 0x7f)
                    ssid[j] = '.';
        }
        printf("%-4u %-33s %02x:%02x:%02x:%02x:%02x:%02x  %s%s%s%s\n",
               e->channel, e->ssid_len ? ssid : "(hidden)",
               e->bssid[0], e->bssid[1], e->bssid[2],
               e->bssid[3], e->bssid[4], e->bssid[5],
               e->wpa3_sae ? "WPA3-SAE " : "",
               e->wpa2_psk ? "WPA2-PSK " : "",
               e->pmf_required ? "PMF-required " :
               e->pmf_capable ? "PMF-capable " : "",
               (!e->rsn_present && !e->privacy) ? "open" : "");
    }
    printf("%d network(s) seen\n", bss_count);
}

/* Send one broadcast probe request on the current channel via the
 * first bulk-OUT endpoint (AC_VO queue in Linux endpoint order). */
static int send_probe(dev_t *dev)
{
    uint8_t frame[64], pkt[128];
    size_t flen, plen;
    ULONG sent = 0;
    if (!dev->bulk_out) {
        fprintf(stderr, "[diag] probe: no bulk OUT pipe\n");
        return -1;
    }
    flen = rt2870_build_probe_req(frame, sizeof(frame), dev->mac,
                                  NULL, 0, dev->probe_seq++);
    plen = rt2870_build_tx_packet(pkt, sizeof(pkt), frame, flen);
    if (!flen || !plen)
        return -1;
    if (!WinUsb_WritePipe(dev->usb, dev->bulk_out, pkt,
                          (ULONG)plen, &sent, NULL)) {
        print_winerr("[diag] probe WinUsb_WritePipe");
        return -1;
    }
    printf("[diag] probe TX ch%d: %lu/%zu bytes on pipe 0x%02x\n",
           dev->channel, (unsigned long)sent, plen, dev->bulk_out);
    return sent == plen ? 0 : -1;
}

static int do_scan(dev_t *dev, int dwell_ms, int probe)
{
    static uint8_t buf[65536];
    int channel;
    unsigned long total_frames = 0, total_bytes = 0, total_timeouts = 0;
    int dumped = 0;
    if (!dev->bulk_in) {
        fprintf(stderr, "no bulk IN pipe\n");
        return -1;
    }
    if (!dev->bulk_in_timeout_ok) {
        fprintf(stderr, "bulk IN timeout policy not set; "
                        "refusing scan (reads could hang)\n");
        return -1;
    }
    bss_count = 0;
    for (channel = 1; channel <= 13; channel++) {
        DWORD start;
        unsigned long frames = 0, bytes = 0, timeouts = 0, bad = 0;
        int probed_mid = 0;
        if (config_channel(dev, channel) != 0) {
            fprintf(stderr, "channel %d config failed\n", channel);
            return -1;
        }
        printf("scanning ch %d (%d MHz)...\n", channel,
               rt2870_channel_freq_mhz(channel));
        fflush(stdout);
        if (probe)
            (void)send_probe(dev);
        start = GetTickCount();
        while ((int)(GetTickCount() - start) < dwell_ms) {
            ULONG got = 0;
            if (!probed_mid && probe &&
                (int)(GetTickCount() - start) >= dwell_ms / 2) {
                probed_mid = 1;
                (void)send_probe(dev);
            }
            if (WinUsb_ReadPipe(dev->usb, dev->bulk_in, buf,
                                sizeof(buf), &got, NULL)) {
                size_t off = 0;
                if (!got)
                    continue;
                bytes += got;
                while (off < got) {
                    rt2870_rx_frame rf;
                    rt2870_bss_entry e;
                    if (rt2870_parse_rx_packet(buf + off, got - off,
                                               &rf) != 0) {
                        bad++;
                        if (!dumped) {
                            ULONG k;
                            dumped = 1;
                            printf("[diag] first unparsable RX "
                                   "transfer %lu bytes:", got);
                            for (k = 0; k < got && k < 48; k++)
                                printf(" %02x", buf[k]);
                            printf("\n");
                        }
                        break;
                    }
                    frames++;
                    if (!dumped) {
                        dumped = 1;
                        printf("[diag] first RX frame: pkt_len=%u "
                               "frame_len=%zu fc=0x%02x%02x "
                               "rssi_raw=%u\n",
                               rf.pkt_len, rf.frame_len,
                               rf.frame_len > 1 ? rf.frame[1] : 0,
                               rf.frame_len > 0 ? rf.frame[0] : 0,
                               rf.rssi_raw);
                    }
                    if (rt2870_parse_beacon(rf.frame, rf.frame_len,
                                            &e) == 0) {
                        if (rf.rssi_raw)
                            e.rssi_dbm = (int8_t)(-12 - dev->lna_gain -
                                                  rf.rssi_raw);
                        record_bss(&e, channel);
                    }
                    if (rf.consumed == 0)
                        break;
                    off += rf.consumed;
                }
            } else if (GetLastError() == ERROR_SEM_TIMEOUT) {
                timeouts++;
            } else {
                print_winerr("WinUsb_ReadPipe");
                return -1;
            }
        }
        printf("[diag] ch%d: rx_frames=%lu rx_bytes=%lu "
               "timeouts=%lu bad=%lu bss=%d\n",
               channel, frames, bytes, timeouts, bad, bss_count);
        total_frames += frames;
        total_bytes += bytes;
        total_timeouts += timeouts;
    }
    printf("[diag] scan total: rx_frames=%lu rx_bytes=%lu "
           "timeouts=%lu\n", total_frames, total_bytes, total_timeouts);
    {
        uint32_t c0 = 0, c1 = 0, c2 = 0;
        (void)reg_read(dev, RX_STA_CNT0, &c0);
        (void)reg_read(dev, RX_STA_CNT1, &c1);
        (void)reg_read(dev, RX_STA_CNT2, &c2);
        printf("[diag] RX_STA_CNT0=0x%08x CNT1=0x%08x CNT2=0x%08x\n",
               c0, c1, c2);
    }
    print_bss();
    return 0;
}

#include "connect.h"

/* ---------- Wintun virtual adapter (skeleton) ----------
 * wintun.dll is NOT bundled (WireGuard LLC, signed driver inside).
 * Download from https://www.wintun.net/ and place wintun.dll beside
 * this exe. Creating an adapter needs administrator rights.
 * Forwarding is not implemented: MLME/connect/datapath come later,
 * so for now this only proves the adapter appears as a wired-style
 * network adapter and packets can be read from its ring. */

typedef struct _WINTUN_ADAPTER *WINTUN_ADAPTER_HANDLE;
typedef struct _WINTUN_SESSION *WINTUN_SESSION_HANDLE;
typedef WINTUN_ADAPTER_HANDLE (WINAPI *PFN_WintunCreateAdapter)(
    LPCWSTR, LPCWSTR, const GUID *);
typedef void (WINAPI *PFN_WintunCloseAdapter)(WINTUN_ADAPTER_HANDLE);
typedef WINTUN_SESSION_HANDLE (WINAPI *PFN_WintunStartSession)(
    WINTUN_ADAPTER_HANDLE, DWORD);
typedef void (WINAPI *PFN_WintunEndSession)(WINTUN_SESSION_HANDLE);
typedef BYTE *(WINAPI *PFN_WintunReceivePacket)(
    WINTUN_SESSION_HANDLE, DWORD *);
typedef void (WINAPI *PFN_WintunReleaseReceivePacket)(
    WINTUN_SESSION_HANDLE, const BYTE *);
typedef HANDLE (WINAPI *PFN_WintunGetReadWaitEvent)(WINTUN_SESSION_HANDLE);
typedef DWORD (WINAPI *PFN_WintunGetRunningDriverVersion)(void);

static int do_wintun_check(int create)
{
    /* Load only the copy beside this exe: a plain LoadLibraryA
     * would also search the current directory and PATH, which is
     * a DLL-planting risk for an admin-run command. */
    char dll_path[MAX_PATH], *slash;
    DWORD exe_len = GetModuleFileNameA(NULL, dll_path, sizeof(dll_path));
    HMODULE dll = NULL;
    if (exe_len > 0 && exe_len < sizeof(dll_path) &&
        (slash = strrchr(dll_path, '\\')) != NULL) {
        snprintf(slash + 1, sizeof(dll_path) - (size_t)(slash + 1 - dll_path),
                 "wintun.dll");
        dll = LoadLibraryA(dll_path);
    }
    PFN_WintunCreateAdapter pCreate;
    PFN_WintunCloseAdapter pClose;
    PFN_WintunStartSession pStart;
    PFN_WintunEndSession pEnd;
    PFN_WintunReceivePacket pRecv;
    PFN_WintunReleaseReceivePacket pRelease;
    PFN_WintunGetReadWaitEvent pWaitEvent;
    PFN_WintunGetRunningDriverVersion pVersion;
    WINTUN_ADAPTER_HANDLE adapter;
    WINTUN_SESSION_HANDLE session;
    DWORD version;
    int i;

    if (!dll) {
        printf("wintun.dll not found beside exe.\n"
               "Get it from https://www.wintun.net/ (signed driver;\n"
               "no test-signing mode needed) and place it here.\n");
        return 1;
    }
    pCreate = (PFN_WintunCreateAdapter)(void *)GetProcAddress(dll, "WintunCreateAdapter");
    pClose = (PFN_WintunCloseAdapter)(void *)GetProcAddress(dll, "WintunCloseAdapter");
    pStart = (PFN_WintunStartSession)(void *)GetProcAddress(dll, "WintunStartSession");
    pEnd = (PFN_WintunEndSession)(void *)GetProcAddress(dll, "WintunEndSession");
    pRecv = (PFN_WintunReceivePacket)(void *)GetProcAddress(dll, "WintunReceivePacket");
    pRelease = (PFN_WintunReleaseReceivePacket)
        (void *)GetProcAddress(dll, "WintunReleaseReceivePacket");
    pWaitEvent = (PFN_WintunGetReadWaitEvent)
        (void *)GetProcAddress(dll, "WintunGetReadWaitEvent");
    pVersion = (PFN_WintunGetRunningDriverVersion)
        (void *)GetProcAddress(dll, "WintunGetRunningDriverVersion");
    if (!pCreate || !pClose || !pStart || !pEnd || !pRecv || !pRelease) {
        fprintf(stderr, "wintun.dll missing expected exports\n");
        FreeLibrary(dll);
        return 1;
    }
    version = pVersion ? pVersion() : 0;
    printf("wintun.dll loaded, running driver version 0x%lx\n",
           (unsigned long)version);
    if (!create) {
        printf("run with 'wintun-create' (admin) to create the adapter\n");
        FreeLibrary(dll);
        return 0;
    }
    adapter = pCreate(L"RT2870", L"RT2870 WinUSB", NULL);
    if (!adapter) {
        print_winerr("WintunCreateAdapter (admin rights required)");
        FreeLibrary(dll);
        return 1;
    }
    printf("adapter 'RT2870' created (wired-style, see Network Connections)\n");
    session = pStart(adapter, 0x400000);
    if (!session) {
        print_winerr("WintunStartSession");
        pClose(adapter);
        FreeLibrary(dll);
        return 1;
    }
    printf("session started; reading packets for 5s "
           "(forwarding to radio not implemented yet)\n");
    for (i = 0; i < 50; i++) {
        DWORD size = 0;
        BYTE *pkt;
        while ((pkt = pRecv(session, &size)) != NULL) {
            printf("  packet %lu bytes\n", (unsigned long)size);
            pRelease(session, pkt);
        }
        if (pWaitEvent)
            WaitForSingleObject(pWaitEvent(session), 100);
        else
            Sleep(100);
    }
    pEnd(session);
    pClose(adapter);
    printf("adapter removed\n");
    FreeLibrary(dll);
    return 0;
}

/* ---------- main ---------- */

static void usage(void)
{
    printf(
"rt2870-usermode v0.4.2 - WLI-UC-G300N (RT2870F) WinUSB prototype\n"
"usage: rt2870-usermode.exe <command> [options]\n"
"  list            list matching USB devices (VID_0411 PID_00E8)\n"
"  info            open via WinUSB, show pipes/chip/EEPROM/MAC\n"
"  init            info + firmware load + radio init\n"
"  scan            init + active scan ch1-13 (probe TX), list networks\n"
"  led on|off|blink  init + LED control (blink = 10 toggles)\n"
"  connect <ssid> [password]  scan + connect (WPA3-SAE/WPA2-PSK/open),\n"
"                    DHCP + gateway ping + DNS check, hold link\n"
"  wintun-check    check wintun.dll presence/version\n"
"  wintun-create   create Wintun adapter briefly (admin)\n"
"options:\n"
"  --fw <path>     rt2870.bin path (default: beside exe, then .\\ )\n"
"  --dwell <ms>    per-channel scan dwell (default 300)\n"
"  --no-probe      passive scan only (no probe request TX)\n"
"  --hold <sec>    connect: hold seconds (default 60, 0=until Ctrl+C)\n"
"  --sae / --wpa2  connect: force AKM instead of preferring SAE\n"
"  --bssid <mac>   connect: pick this BSSID when SSID matches several\n"
"\n"
"Prerequisite: bind the device to WinUSB (e.g. Zadig) first.\n"
"Place rt2870.bin beside the exe (bundled in the release zip).\n");
}

static BOOL WINAPI connect_ctrl_handler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT ||
        type == CTRL_CLOSE_EVENT) {
        g_connect_stop = 1;
        return TRUE;
    }
    return FALSE;
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "list";
    const char *fw_path = NULL;
    const char *connect_ssid = NULL, *connect_password = NULL;
    const char *connect_bssid = NULL;
    int dwell = 300, probe = 1, i;
    int hold_seconds = 60, force_akm = 0;
    dev_t dev;

    SetConsoleOutputCP(CP_UTF8);
    for (i = 2; i < argc; i++) {
        if (strcmp(cmd, "led") == 0 && i == 2 &&
            argv[i][0] != '-')
            continue; /* led mode argument */
        if (strcmp(cmd, "connect") == 0 && argv[i][0] != '-') {
            if (!connect_ssid)
                connect_ssid = argv[i];
            else if (!connect_password)
                connect_password = argv[i];
            else {
                fprintf(stderr, "too many connect arguments\n");
                return 2;
            }
            continue;
        }
        if (strcmp(argv[i], "--fw") == 0 && i + 1 < argc) {
            fw_path = argv[++i];
        } else if (strcmp(argv[i], "--no-probe") == 0) {
            probe = 0;
        } else if (strcmp(argv[i], "--sae") == 0) {
            force_akm = 8;
        } else if (strcmp(argv[i], "--wpa2") == 0) {
            force_akm = 2;
        } else if (strcmp(argv[i], "--bssid") == 0 && i + 1 < argc) {
            connect_bssid = argv[++i];
        } else if (strcmp(argv[i], "--hold") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 0 || v > 86400) {
                fprintf(stderr, "invalid --hold (0..86400)\n");
                return 2;
            }
            hold_seconds = (int)v;
        } else if (strcmp(argv[i], "--dwell") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 0 || v > 10000) {
                fprintf(stderr, "invalid --dwell (0..10000 ms)\n");
                return 2;
            }
            dwell = (int)v;
        } else {
            fprintf(stderr, "unknown or incomplete option: %s\n",
                    argv[i]);
            usage();
            return 2;
        }
    }
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0) {
        usage();
        return 0;
    }
    if (strcmp(cmd, "wintun-check") == 0)
        return do_wintun_check(0);
    if (strcmp(cmd, "wintun-create") == 0)
        return do_wintun_check(1);

    memset(&dev, 0, sizeof(dev));
    if (strcmp(cmd, "list") == 0) {
        int n = enumerate(&dev, 0, 1);
        if (n == 0)
            printf("no VID_0411&PID_00E8 device found\n");
        else
            printf("%d device(s). If 'info' fails to open, bind it to "
                   "WinUSB with Zadig first.\n", n);
        return n > 0 ? 0 : 1;
    }
    if (strcmp(cmd, "info") != 0 && strcmp(cmd, "init") != 0 &&
        strcmp(cmd, "scan") != 0 && strcmp(cmd, "led") != 0 &&
        strcmp(cmd, "connect") != 0) {
        usage();
        return 2;
    }
    if (enumerate(&dev, 1, 1) <= 0 || !dev.usb) {
        fprintf(stderr, "device not opened. Plug in WLI-UC-G300N and "
                        "bind it to WinUSB (Zadig) first.\n");
        return 1;
    }
    if (query_pipes(&dev) != 0 || read_chip_eeprom(&dev) != 0) {
        WinUsb_Free(dev.usb);
        CloseHandle(dev.file);
        return 1;
    }
    if (strcmp(cmd, "info") == 0) {
        WinUsb_Free(dev.usb);
        CloseHandle(dev.file);
        return 0;
    }
    {
        size_t fw_len = 0;
        char used[MAX_PATH] = {0};
        uint8_t *fw = find_firmware(fw_path, &fw_len, used, sizeof(used));
        if (!fw) {
            fprintf(stderr, "rt2870.bin not found (use --fw <path>). "
                            "It is not bundled; get it from "
                            "linux-firmware.\n");
            WinUsb_Free(dev.usb);
            CloseHandle(dev.file);
            return 1;
        }
        printf("firmware: %s (%zu bytes)\n", used, fw_len);
        if (load_firmware(&dev, fw, fw_len) != 0 ||
            enable_radio(&dev) != 0) {
            free(fw);
            WinUsb_Free(dev.usb);
            CloseHandle(dev.file);
            return 1;
        }
        free(fw);
    }
    if (strcmp(cmd, "led") == 0) {
        const char *mode = argc > 2 ? argv[2] : "on";
        int k;
        if (strcmp(mode, "on") == 0)
            led_set(&dev, 1);
        else if (strcmp(mode, "off") == 0)
            led_set(&dev, 0);
        else if (strcmp(mode, "blink") == 0) {
            for (k = 0; k < 10; k++) {
                led_set(&dev, k % 2 == 0);
                Sleep(500);
            }
            led_set(&dev, 0);
        } else {
            fprintf(stderr, "usage: led on|off|blink\n");
            WinUsb_Free(dev.usb);
            CloseHandle(dev.file);
            return 2;
        }
    }
    if (strcmp(cmd, "scan") == 0 && do_scan(&dev, dwell, probe) != 0) {
        WinUsb_Free(dev.usb);
        CloseHandle(dev.file);
        return 1;
    }
    if (strcmp(cmd, "connect") == 0) {
        int rc = 1, k, best = -1;
        if (!connect_ssid) {
            fprintf(stderr, "usage: connect <ssid> [password]\n");
            WinUsb_Free(dev.usb);
            CloseHandle(dev.file);
            return 2;
        }
        SetConsoleCtrlHandler(connect_ctrl_handler, TRUE);
        if (do_scan(&dev, dwell, probe) != 0) {
            WinUsb_Free(dev.usb);
            CloseHandle(dev.file);
            return 1;
        }
        for (k = 0; k < bss_count; k++) {
            char ssid[RT2870_SSID_MAX + 1];
            memcpy(ssid, bss_list[k].ssid, bss_list[k].ssid_len);
            ssid[bss_list[k].ssid_len] = 0;
            if (strcmp(ssid, connect_ssid) != 0)
                continue;
            if (connect_bssid) {
                char mac[18];
                mac_str(bss_list[k].bssid, mac);
                if (_stricmp(mac, connect_bssid) != 0)
                    continue;
            }
            if (best < 0 ||
                bss_list[k].rssi_dbm > bss_list[best].rssi_dbm)
                best = k;
        }
        if (best < 0) {
            fprintf(stderr, "SSID '%s' not found in scan\n",
                    connect_ssid);
        } else {
            rc = do_connect_bss(&dev, &bss_list[best],
                                connect_password, force_akm,
                                hold_seconds) == 0 ? 0 : 1;
        }
        WinUsb_Free(dev.usb);
        CloseHandle(dev.file);
        return rc;
    }
    WinUsb_Free(dev.usb);
    CloseHandle(dev.file);
    return 0;
}
