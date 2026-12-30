/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * KMDF + WiFiCx prototype for BUFFALO WLI-UC-G300N (RT2870F+RT2820),
 * USB\VID_0411&PID_00E8. Stage 2: USB enumeration, chipset/EEPROM
 * read, firmware load, MAC/BBP initialization, channel config
 * (RF2xxx RF1-RF4 writes), RX filter, capability declaration
 * (incl. WPA3-SAE/PMF), adapter + datapath queue creation, and a
 * scan worker skeleton. Connect/datapath TX-RX are not implemented.
 *
 * Register constants and sequences follow Linux rt2800usb/rt2800lib
 * (GPL-2.0-or-later; this file is GPL-3.0-or-later). Not installed
 * on any device; test-signing required. See README.md.
 */
#include <ntddk.h>
#include <wdf.h>
#include <usb.h>
#include <usbdlib.h>
#include <wdfusb.h>
#include <netadaptercx.h>
#include <wificx.h>
#include <dot11wificxintf.h>
#include "../host-test/fw_slice.h"
#include "scan_logic.h"

/* rt2x00usb vendor requests */
#define USB_DEVICE_MODE   0x01
#define USB_SINGLE_WRITE  0x02
#define USB_SINGLE_READ   0x03
#define USB_MULTI_WRITE   0x06
#define USB_MULTI_READ    0x07
#define USB_EEPROM_READ   0x09
#define USB_MODE_FIRMWARE 0x08

/* CSR registers */
#define MAC_CSR0          0x1000
#define MAC_SYS_CTRL      0x1004
#define MAC_ADDR_DW0      0x1008
#define MAC_ADDR_DW1      0x100c
#define MAC_BSSID_DW0     0x1010
#define MAC_BSSID_DW1     0x1014
#define BBP_CSR_CFG       0x101c
#define RF_CSR_CFG0       0x1020
/* rt2800 mailbox block is 0x70xx (Linux rt2800.h); 0x0408/0x040c
 * used before were in the HOST_CMD_CSR area. */
#define H2M_MAILBOX_CSR   0x7010
#define H2M_MAILBOX_CID   0x7014
#define H2M_MAILBOX_STATUS 0x701c
#define RX_FILTER_CFG     0x1400
#define EFUSE_CTRL        0x0580
#define USB_DMA_CFG       0x02a0
#define WPDMA_GLO_CFG     0x0208

#define MAC_SYS_CTRL_ENABLE_TX 0x04
#define MAC_SYS_CTRL_ENABLE_RX 0x08

typedef struct _DEVICE_CONTEXT {
    WDFDEVICE Device;
    WDFUSBDEVICE UsbDevice;
    WDFUSBINTERFACE UsbInterface;
    WDFUSBPIPE BulkInPipe;
    WDFUSBPIPE BulkOutPipe;
    USHORT Chipset;
    USHORT Revision;
    UCHAR MacAddress[6];
    UCHAR Eeprom[512];
    BOOLEAN EepromValid;
    BOOLEAN RadioReady;
    UCHAR CurrentChannel;
    /* scan state */
    WDFWORKITEM ScanWorkItem;
    volatile LONG ScanRunning;
    rt2870_bss_entry BssList[32];
    ULONG BssCount;
} DEVICE_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(DEVICE_CONTEXT, DeviceGetContext)

typedef struct _QUEUE_CONTEXT {
    NETPACKETQUEUE Queue;
} QUEUE_CONTEXT;
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(QUEUE_CONTEXT, QueueGetContext)

/* ---------- USB vendor requests / register access ---------- */

static NTSTATUS VendorRequest(DEVICE_CONTEXT *ctx, BOOLEAN in, UCHAR req,
                              USHORT value, USHORT index,
                              PVOID buf, ULONG len)
{
    WDF_USB_CONTROL_SETUP_PACKET setup;
    WDF_MEMORY_DESCRIPTOR mem;
    WDF_REQUEST_SEND_OPTIONS opts;
    WDF_USB_CONTROL_SETUP_PACKET_INIT_VENDOR(&setup,
        in ? BmRequestDeviceToHost : BmRequestHostToDevice,
        BmRequestToDevice, req, value, index);
    WDF_MEMORY_DESCRIPTOR_INIT_BUFFER(&mem, buf, len);
    WDF_REQUEST_SEND_OPTIONS_INIT(&opts, WDF_REQUEST_SEND_OPTION_TIMEOUT);
    WDF_REQUEST_SEND_OPTIONS_SET_TIMEOUT(&opts, WDF_REL_TIMEOUT_IN_SEC(5));
    return WdfUsbTargetDeviceSendControlTransferSynchronously(
        ctx->UsbDevice, WDF_NO_HANDLE, &opts, &setup, &mem, NULL);
}

static NTSTATUS RegRead32(DEVICE_CONTEXT *ctx, USHORT addr, ULONG *val)
{
    return VendorRequest(ctx, TRUE, USB_MULTI_READ, 0, addr, val, 4);
}
static NTSTATUS RegWrite32(DEVICE_CONTEXT *ctx, USHORT addr, ULONG val)
{
    return VendorRequest(ctx, FALSE, USB_MULTI_WRITE, 0, addr, &val, 4);
}
static NTSTATUS RegUpdate32(DEVICE_CONTEXT *ctx, USHORT addr,
                            ULONG mask, ULONG val)
{
    ULONG reg;
    NTSTATUS st = RegRead32(ctx, addr, &reg);
    if (!NT_SUCCESS(st))
        return st;
    return RegWrite32(ctx, addr, (reg & ~mask) | (val & mask));
}

static VOID DelayUs(ULONG us)
{
    LARGE_INTEGER interval;
    interval.QuadPart = -(LONGLONG)us * 10; /* 100ns units */
    KeDelayExecutionThread(KernelMode, FALSE, &interval);
}

/* ---------- BBP / RF indirect access ---------- */

static NTSTATUS BbpWrite(DEVICE_CONTEXT *ctx, UCHAR reg, UCHAR val)
{
    ULONG csr;
    int i;
    for (i = 0; i < 100; i++) {
        NTSTATUS st = RegRead32(ctx, BBP_CSR_CFG, &csr);
        if (!NT_SUCCESS(st))
            return st;
        if (!(csr & 0x00020000)) /* BUSY */
            break;
        DelayUs(10);
    }
    if (i == 100)
        return STATUS_DEVICE_BUSY;
    /* BUSY set, READ_CONTROL=0 (write). BBP_RW_MODE (0x00080000,
     * parallel) is PCI/SoC only in Linux rt2800lib; USB parts use
     * serial mode (bit clear). Same fix as usermode v0.3.1. */
    csr = (ULONG)val | ((ULONG)reg << 8) | 0x00020000;
    return RegWrite32(ctx, BBP_CSR_CFG, csr);
}

static NTSTATUS RfWrite(DEVICE_CONTEXT *ctx, ULONG val)
{
    ULONG csr;
    int i;
    for (i = 0; i < 100; i++) {
        NTSTATUS st = RegRead32(ctx, RF_CSR_CFG0, &csr);
        if (!NT_SUCCESS(st))
            return st;
        if (!(csr & 0x80000000)) /* BUSY */
            break;
        DelayUs(10);
    }
    if (i == 100)
        return STATUS_DEVICE_BUSY;
    return RegWrite32(ctx, RF_CSR_CFG0, (val & 0x1fffffff) | 0x80000000);
}

/* ---------- EEPROM ---------- */

static USHORT EepromWord(DEVICE_CONTEXT *ctx, ULONG wordOffset)
{
    ULONG byteOffset = wordOffset * 2;
    return (USHORT)(ctx->Eeprom[byteOffset] |
                    (ctx->Eeprom[byteOffset + 1] << 8));
}

static NTSTATUS ReadEeprom(DEVICE_CONTEXT *ctx)
{
    ULONG efuse;
    NTSTATUS st = RegRead32(ctx, EFUSE_CTRL, &efuse);
    if (NT_SUCCESS(st) && (efuse & 0x80000000)) {
        /* EFUSE path: TODO implement block reads (EFUSE_DATA0..3).
         * Fall through to EEPROM read; may fail on EFUSE parts. */
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "rt2870: EFUSE present, EEPROM read may not work\n");
    }
    st = VendorRequest(ctx, TRUE, USB_EEPROM_READ, 0, 0,
                       ctx->Eeprom, sizeof(ctx->Eeprom));
    if (!NT_SUCCESS(st))
        return st;
    ctx->EepromValid = TRUE;
    RtlCopyMemory(ctx->MacAddress, &ctx->Eeprom[4], 6);
    return STATUS_SUCCESS;
}

/* ---------- Firmware ---------- */

/* Load rt2870.bin slice to 0x3000 and start the 8051 MCU. The blob
 * itself is NOT GPL (redistributable, unmodified) and is not embedded
 * in this source tree; supply it separately. */
static NTSTATUS LoadFirmware(DEVICE_CONTEXT *ctx, const UCHAR *fw,
                             size_t fwLen)
{
    size_t off = 0, len = 0, done = 0;
    NTSTATUS st;
    ULONG reg = 0;
    int i;

    if (rt2870_fw_slice(ctx->Chipset, fwLen, &off, &len) != 0)
        return STATUS_INVALID_PARAMETER;
    for (i = 0; i < 100; i++) {
        st = RegRead32(ctx, MAC_CSR0, &reg);
        if (NT_SUCCESS(st) && reg != 0 && reg != 0xffffffff)
            break;
        DelayUs(1000);
    }
    while (done < len) {
        ULONG chunk = (ULONG)min(len - done, (size_t)64);
        st = VendorRequest(ctx, FALSE, USB_MULTI_WRITE, 0,
                           (USHORT)(RT2870_FW_IMAGE_BASE + done),
                           (PVOID)(fw + off + done), chunk);
        if (!NT_SUCCESS(st))
            return st;
        done += chunk;
    }
    RegWrite32(ctx, H2M_MAILBOX_CID, 0xffffffff);
    RegWrite32(ctx, H2M_MAILBOX_STATUS, 0xffffffff);
    /* Mode goes in wValue, wIndex=0 (Linux rt2x00usb_vendor_request_sw
     * -> usb_control_msg(value=mode, index=offset=0)). */
    st = VendorRequest(ctx, FALSE, USB_DEVICE_MODE,
                       USB_MODE_FIRMWARE, 0, NULL, 0);
    if (!NT_SUCCESS(st))
        return st;
    DelayUs(10000);
    return RegWrite32(ctx, H2M_MAILBOX_CSR, 0);
}

/* ---------- Radio initialization ---------- */

static NTSTATUS InitMacRegisters(DEVICE_CONTEXT *ctx)
{
    /* Subset of rt2800_init_registers relevant to scan bring-up.
     * Full table must be reconciled with the source before use. */
    static const struct { USHORT addr; ULONG val; } regs[] = {
        { MAC_SYS_CTRL, 0x00000000 },
        { RX_FILTER_CFG, 0x0001bf93 }, /* monitoring filter: accept
                                          broadcast/multicast/not-to-me;
                                          drop CRC/PHY/ver/dup/ctrl */
    };
    ULONG i;
    for (i = 0; i < ARRAYSIZE(regs); i++) {
        NTSTATUS st = RegWrite32(ctx, regs[i].addr, regs[i].val);
        if (!NT_SUCCESS(st))
            return st;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS InitBbp(DEVICE_CONTEXT *ctx)
{
    /* rt2800_init_bbp_28xx; rev >= RT2860D (0x0101) differs.
     * Mutable copy: MSVC C mode rejects non-constant initializers. */
    struct { UCHAR reg; UCHAR val; } bbp[] = {
        { 65, 0x2c }, { 66, 0x38 }, { 69, 0x12 }, { 73, 0x10 },
        { 70, 0x0a }, { 81, 0x37 }, { 82, 0x62 }, { 83, 0x6a },
        { 84, 0x99 }, { 86, 0x00 }, { 91, 0x04 }, { 92, 0x00 },
        { 103, 0x00 }, { 105, 0x05 }, { 106, 0x35 },
    };
    if (ctx->Revision >= 0x0101) {
        bbp[2].val = 0x16; /* BBP69 */
        bbp[3].val = 0x12; /* BBP73 */
        bbp[8].val = 0x19; /* BBP84 */
    }
    ULONG i;
    for (i = 0; i < ARRAYSIZE(bbp); i++) {
        NTSTATUS st = BbpWrite(ctx, bbp[i].reg, bbp[i].val);
        if (!NT_SUCCESS(st))
            return st;
    }
    /* EEPROM BBP override table: words 0x78..0x87 */
    if (ctx->EepromValid) {
        ULONG w;
        for (w = 0x78; w < 0x88; w++) {
            USHORT entry = EepromWord(ctx, w);
            if (entry == 0xffff || entry == 0x0000)
                continue;
            BbpWrite(ctx, (UCHAR)(entry >> 8), (UCHAR)(entry & 0xff));
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS SetMacAddress(DEVICE_CONTEXT *ctx)
{
    ULONG dw0, dw1;
    RtlCopyMemory(&dw0, ctx->MacAddress, 4);
    dw1 = (ULONG)ctx->MacAddress[4] | ((ULONG)ctx->MacAddress[5] << 8) |
          0x00ff0000; /* UNICAST_TO_ME_MASK */
    NTSTATUS st = RegWrite32(ctx, MAC_ADDR_DW0, dw0);
    if (!NT_SUCCESS(st))
        return st;
    st = RegWrite32(ctx, MAC_ADDR_DW1, dw1);
    if (!NT_SUCCESS(st))
        return st;
    /* Broadcast BSSID for scan (DROP_NOT_MY_BSSD is off in filter) */
    RegWrite32(ctx, MAC_BSSID_DW0, 0xffffffff);
    return RegWrite32(ctx, MAC_BSSID_DW1, 0x0000ffff);
}

/* RF1-RF4 values per channel (RT2820, 2.4 GHz), before embedding
 * freq offset / antenna / TX power fields. */
static const struct { ULONG rf1, rf2, rf3, rf4; } RfTable[14] = {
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

static NTSTATUS ConfigChannel(DEVICE_CONTEXT *ctx, UCHAR channel)
{
    ULONG rf1, rf2, rf3, rf4;
    int round;
    if (channel < 1 || channel > 14)
        return STATUS_INVALID_PARAMETER;
    rf1 = RfTable[channel - 1].rf1;
    rf2 = RfTable[channel - 1].rf2;
    rf3 = RfTable[channel - 1].rf3;
    rf4 = RfTable[channel - 1].rf4;

    if (ctx->EepromValid) {
        USHORT freq = EepromWord(ctx, 0x1d);
        UCHAR pwr1 = ctx->Eeprom[0x52 + channel - 1];
        UCHAR pwr2 = ctx->Eeprom[0x60 + channel - 1];
        if (pwr1 > 31) pwr1 = 31;
        if (pwr2 > 31) pwr2 = 31;
        rf4 = (rf4 & ~0x001f8000) | (((ULONG)freq & 0x3f) << 15);
        rf3 = (rf3 & ~0x00003e00) | ((ULONG)pwr1 << 9);
        rf4 = (rf4 & ~0x000007c0) | ((ULONG)pwr2 << 6);
    }
    rf4 &= ~0x00200000; /* HT40 off: scan is HT20 */

    for (round = 0; round < 3; round++) {
        ULONG rf3v = (round == 1) ? (rf3 | 0x4) : (rf3 & ~0x4u);
        NTSTATUS st;
        st = RfWrite(ctx, rf1); if (!NT_SUCCESS(st)) return st;
        st = RfWrite(ctx, rf2); if (!NT_SUCCESS(st)) return st;
        st = RfWrite(ctx, rf3v); if (!NT_SUCCESS(st)) return st;
        st = RfWrite(ctx, rf4); if (!NT_SUCCESS(st)) return st;
        DelayUs(200);
    }
    ctx->CurrentChannel = channel;
    DelayUs(1500);
    return STATUS_SUCCESS;
}

static NTSTATUS EnableRadio(DEVICE_CONTEXT *ctx)
{
    /* Linux order: init_registers before USB_DMA_CFG. Writing
     * USB_DMA_CFG first stalled on real hardware (usermode
     * v0.3.3, error 31). */
    NTSTATUS st = InitMacRegisters(ctx);
    if (!NT_SUCCESS(st))
        return st;
    /* rt2800usb_enable_radio(): USB bulk DMA enable. Without
     * RX_BULK_EN/TX_BULK_EN no frame moves over bulk pipes. */
    st = RegWrite32(ctx, USB_DMA_CFG,
                    128 | (45u << 8) | 0x00400000 | 0x00800000 /* AGG_LIMIT: ((128*2432)/1024)-3, Linux DATA_FRAME_SIZE */);
    if (!NT_SUCCESS(st))
        return st;
    st = InitBbp(ctx);
    if (!NT_SUCCESS(st))
        return st;
    st = SetMacAddress(ctx);
    if (!NT_SUCCESS(st))
        return st;
    st = RegUpdate32(ctx, MAC_SYS_CTRL,
                     MAC_SYS_CTRL_ENABLE_TX | MAC_SYS_CTRL_ENABLE_RX,
                     MAC_SYS_CTRL_ENABLE_TX);
    if (!NT_SUCCESS(st))
        return st;
    DelayUs(50);
    /* WPDMA TX/RX DMA enable (disabled during firmware load) */
    st = RegUpdate32(ctx, WPDMA_GLO_CFG, 0x01 | 0x04 | 0x40,
                     0x01 | 0x04 | 0x40);
    if (!NT_SUCCESS(st))
        return st;
    st = RegUpdate32(ctx, MAC_SYS_CTRL,
                     MAC_SYS_CTRL_ENABLE_TX | MAC_SYS_CTRL_ENABLE_RX,
                     MAC_SYS_CTRL_ENABLE_TX | MAC_SYS_CTRL_ENABLE_RX);
    if (NT_SUCCESS(st))
        ctx->RadioReady = TRUE;
    return st;
}

/* ---------- Scan worker (skeleton) ---------- */

static VOID EvtScanWorkItem(WDFWORKITEM workItem)
{
    DEVICE_CONTEXT *ctx = DeviceGetContext(WdfWorkItemGetParentObject(workItem));
    UCHAR channel;
    ctx->BssCount = 0;
    for (channel = 1; channel <= 13; channel++) {
        if (!ctx->RadioReady)
            break;
        ConfigChannel(ctx, channel);
        /* TODO: send broadcast probe request on bulk OUT
         * (TXINFO+TXWI+frame, see README), dwell ~110ms collecting
         * beacons/probe responses from bulk IN into BssList via
         * rt2870_parse_beacon(), then indicate BSS entry list. */
        DelayUs(110000);
    }
    InterlockedExchange(&ctx->ScanRunning, 0);
}

/* ---------- WiFiCx callbacks ---------- */

static VOID EvtWifiDeviceSendCommand(WDFDEVICE device, WIFIREQUEST request)
{
    DEVICE_CONTEXT *ctx = DeviceGetContext(device);
    UINT16 messageId = WifiRequestGetMessageId(request);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "rt2870: WiFiCx command 0x%x\n", messageId);
    /* TODO: dispatch OID_WDI_TASK_SCAN to the scan worker and send
     * M3 + M4 (SCAN_COMPLETE) with BSS indications; CONNECT/ROAM and
     * SAE parameter indication are design-stage (see README). */
    UNREFERENCED_PARAMETER(ctx);
    WifiRequestComplete(request, STATUS_NOT_SUPPORTED,
                        sizeof(WDI_MESSAGE_HEADER));
}

static VOID EvtTxQueueAdvance(NETPACKETQUEUE queue)
{
    UNREFERENCED_PARAMETER(queue);
    /* TODO: datapath TX (802.3 -> 802.11, TXINFO/TXWI, bulk OUT) */
}
static VOID EvtTxQueueSetNotificationEnabled(NETPACKETQUEUE queue,
                                             BOOLEAN enabled)
{
    UNREFERENCED_PARAMETER(queue);
    UNREFERENCED_PARAMETER(enabled);
}
static VOID EvtTxQueueCancel(NETPACKETQUEUE queue)
{
    UNREFERENCED_PARAMETER(queue);
}
static VOID EvtRxQueueAdvance(NETPACKETQUEUE queue)
{
    UNREFERENCED_PARAMETER(queue);
    /* TODO: datapath RX (bulk IN, RXINFO/RXWI/RXD strip) */
}
static VOID EvtRxQueueSetNotificationEnabled(NETPACKETQUEUE queue,
                                             BOOLEAN enabled)
{
    UNREFERENCED_PARAMETER(queue);
    UNREFERENCED_PARAMETER(enabled);
}
static VOID EvtRxQueueCancel(NETPACKETQUEUE queue)
{
    UNREFERENCED_PARAMETER(queue);
}

static NTSTATUS EvtAdapterCreateTxQueue(NETADAPTER adapter,
                                        NETTXQUEUE_INIT *init)
{
    NET_PACKET_QUEUE_CONFIG cfg;
    WDF_OBJECT_ATTRIBUTES attrs;
    NETPACKETQUEUE queue;
    UNREFERENCED_PARAMETER(adapter);
    NET_PACKET_QUEUE_CONFIG_INIT(&cfg, EvtTxQueueAdvance,
                                 EvtTxQueueSetNotificationEnabled,
                                 EvtTxQueueCancel);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QUEUE_CONTEXT);
    return NetTxQueueCreate(init, &attrs, &cfg, &queue);
}

static NTSTATUS EvtAdapterCreateRxQueue(NETADAPTER adapter,
                                        NETRXQUEUE_INIT *init)
{
    NET_PACKET_QUEUE_CONFIG cfg;
    WDF_OBJECT_ATTRIBUTES attrs;
    NETPACKETQUEUE queue;
    UNREFERENCED_PARAMETER(adapter);
    NET_PACKET_QUEUE_CONFIG_INIT(&cfg, EvtRxQueueAdvance,
                                 EvtRxQueueSetNotificationEnabled,
                                 EvtRxQueueCancel);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, QUEUE_CONTEXT);
    return NetRxQueueCreate(init, &attrs, &cfg, &queue);
}

static NTSTATUS EvtWifiDeviceCreateAdapter(WDFDEVICE device,
                                           NETADAPTER_INIT *adapterInit)
{
    NET_ADAPTER_DATAPATH_CALLBACKS datapath;
    WDF_OBJECT_ATTRIBUTES attrs;
    NETADAPTER adapter;
    NTSTATUS st;
    UNREFERENCED_PARAMETER(device);
    NET_ADAPTER_DATAPATH_CALLBACKS_INIT(&datapath,
                                        EvtAdapterCreateTxQueue,
                                        EvtAdapterCreateRxQueue);
    NetAdapterInitSetDatapathCallbacks(adapterInit, &datapath);
    WDF_OBJECT_ATTRIBUTES_INIT(&attrs);
    st = NetAdapterCreate(adapterInit, &attrs, &adapter);
    if (!NT_SUCCESS(st))
        return st;
    st = WifiAdapterInitialize(adapter);
    if (!NT_SUCCESS(st))
        return st;
    return NetAdapterStart(adapter);
}

static NTSTATUS EvtWifiDeviceCreateWifiDirectDevice(
    WDFDEVICE device, WIFIDIRECT_DEVICE_INIT *init)
{
    UNREFERENCED_PARAMETER(device);
    UNREFERENCED_PARAMETER(init);
    return STATUS_NOT_SUPPORTED; /* STA only for now */
}

/* ---------- Capabilities ---------- */

static NTSTATUS DeclareCapabilities(WDFDEVICE device)
{
    WIFI_DEVICE_CAPABILITIES devCaps;
    WIFI_STATION_CAPABILITIES staCaps;
    static const DOT11_AUTH_CIPHER_PAIR unicast[] = {
        { DOT11_AUTH_ALGO_RSNA_PSK,  DOT11_CIPHER_ALGO_CCMP },
        { DOT11_AUTH_ALGO_WPA3_SAE,  DOT11_CIPHER_ALGO_CCMP },
    };
    static const DOT11_AUTH_CIPHER_PAIR mgmt[] = {
        { DOT11_AUTH_ALGO_WPA3_SAE,  DOT11_CIPHER_ALGO_BIP },
    };
    WIFI_DEVICE_CAPABILITIES_INIT(&devCaps);
    devCaps.SAEAuthenticationSupported = TRUE;
    NTSTATUS st = WifiDeviceSetDeviceCapabilities(device, &devCaps);
    if (!NT_SUCCESS(st))
        return st;
    WIFI_STATION_CAPABILITIES_INIT(&staCaps);
    staCaps.MFPCapable = TRUE;
    staCaps.NumSupportedUnicastAlgorithms = ARRAYSIZE(unicast);
    staCaps.UnicastAlgorithmsList = (PDOT11_AUTH_CIPHER_PAIR)unicast;
    staCaps.NumSupportedMulticastMgmtAlgorithms = ARRAYSIZE(mgmt);
    staCaps.MulticastMgmtAlgorithmsList = (PDOT11_AUTH_CIPHER_PAIR)mgmt;
    return WifiDeviceSetStationCapabilities(device, &staCaps);
}

/* ---------- PnP ---------- */

static NTSTATUS EvtDevicePrepareHardware(WDFDEVICE device,
                                         WDFCMRESLIST resourcesRaw,
                                         WDFCMRESLIST resourcesTranslated)
{
    DEVICE_CONTEXT *ctx = DeviceGetContext(device);
    WDF_USB_DEVICE_CREATE_CONFIG cfg;
    WDF_WORKITEM_CONFIG workCfg;
    WDF_OBJECT_ATTRIBUTES workAttrs;
    ULONG macCsr0 = 0;
    BYTE i, pipeCount;
    NTSTATUS st;
    UNREFERENCED_PARAMETER(resourcesRaw);
    UNREFERENCED_PARAMETER(resourcesTranslated);

    ctx->Device = device;
    WDF_USB_DEVICE_CREATE_CONFIG_INIT(&cfg, USBD_CLIENT_CONTRACT_VERSION_602);
    st = WdfUsbTargetDeviceCreateWithParameters(
        device, &cfg, WDF_NO_OBJECT_ATTRIBUTES, &ctx->UsbDevice);
    if (!NT_SUCCESS(st))
        return st;
    ctx->UsbInterface = WdfUsbTargetDeviceGetInterface(ctx->UsbDevice, 0);
    if (!ctx->UsbInterface)
        return STATUS_DEVICE_CONFIGURATION_ERROR;

    pipeCount = WdfUsbInterfaceGetNumConfiguredPipes(ctx->UsbInterface);
    for (i = 0; i < pipeCount; i++) {
        WDF_USB_PIPE_INFORMATION info;
        WDFUSBPIPE pipe = WdfUsbInterfaceGetConfiguredPipe(
            ctx->UsbInterface, i, &info);
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
                   "rt2870: pipe %u addr=0x%02x type=%d max=%u\n",
                   i, info.EndpointAddress, info.PipeType,
                   info.MaximumPacketSize);
        if (info.PipeType == WdfUsbPipeTypeBulk) {
            if (USB_ENDPOINT_DIRECTION_IN(info.EndpointAddress) &&
                !ctx->BulkInPipe)
                ctx->BulkInPipe = pipe;
            if (USB_ENDPOINT_DIRECTION_OUT(info.EndpointAddress) &&
                !ctx->BulkOutPipe)
                ctx->BulkOutPipe = pipe;
        }
    }

    st = RegRead32(ctx, MAC_CSR0, &macCsr0);
    if (!NT_SUCCESS(st))
        return st;
    ctx->Chipset = (USHORT)(macCsr0 >> 16);
    ctx->Revision = (USHORT)(macCsr0 & 0xffff);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "rt2870: chipset=0x%04x revision=0x%04x\n",
               ctx->Chipset, ctx->Revision);

    st = ReadEeprom(ctx);
    if (!NT_SUCCESS(st)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "rt2870: EEPROM read failed 0x%x\n", st);
        /* Continue: capabilities can still be declared. */
    }

    /* Firmware blob is supplied separately (not in this tree).
     * TODO: read rt2870.bin from driver store / registry path, then
     * LoadFirmware() + EnableRadio(). Until then RadioReady=FALSE
     * and scan is a no-op. */
    if (FALSE) { LoadFirmware(ctx, NULL, 0); EnableRadio(ctx); }

    WDF_WORKITEM_CONFIG_INIT(&workCfg, EvtScanWorkItem);
    WDF_OBJECT_ATTRIBUTES_INIT(&workAttrs);
    workAttrs.ParentObject = device;
    st = WdfWorkItemCreate(&workCfg, &workAttrs, &ctx->ScanWorkItem);
    if (!NT_SUCCESS(st))
        return st;

    return DeclareCapabilities(device);
}

NTSTATUS EvtDriverDeviceAdd(WDFDRIVER driver, PWDFDEVICE_INIT deviceInit)
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnp;
    WDF_OBJECT_ATTRIBUTES attrs;
    WIFI_DEVICE_CONFIG wifiCfg;
    WDFDEVICE device;
    NTSTATUS st;
    UNREFERENCED_PARAMETER(driver);

    st = NetDeviceInitConfig(deviceInit);
    if (!NT_SUCCESS(st))
        return st;
    st = WifiDeviceInitConfig(deviceInit);
    if (!NT_SUCCESS(st))
        return st;
    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnp);
    pnp.EvtDevicePrepareHardware = EvtDevicePrepareHardware;
    WdfDeviceInitSetPnpPowerEventCallbacks(deviceInit, &pnp);
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&attrs, DEVICE_CONTEXT);
    st = WdfDeviceCreate(&deviceInit, &attrs, &device);
    if (!NT_SUCCESS(st))
        return st;
    WIFI_DEVICE_CONFIG_INIT(&wifiCfg, WDI_VERSION_LATEST,
                            EvtWifiDeviceSendCommand,
                            EvtWifiDeviceCreateAdapter,
                            EvtWifiDeviceCreateWifiDirectDevice);
    return WifiDeviceInitialize(device, &wifiCfg);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driverObject, PUNICODE_STRING regPath)
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, EvtDriverDeviceAdd);
    return WdfDriverCreate(driverObject, regPath,
                           WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
