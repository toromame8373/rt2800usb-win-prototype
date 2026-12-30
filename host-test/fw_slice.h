/* SPDX-License-Identifier: GPL-3.0-or-later */
/* rt2870.bin slice selection, mirroring Linux rt2800usb logic:
 * firmware is 4096 or 8192 bytes; chipsets 0x2860/0x2872/0x3070 use the
 * first 4096 bytes, others (incl. RT2870) use offset 4096, length 4096. */
#ifndef FW_SLICE_H
#define FW_SLICE_H
#ifdef RT2870_KERNEL
typedef unsigned short uint16_t;
#else
#include <stddef.h>
#include <stdint.h>
#endif

#define RT2870_FW_IMAGE_BASE 0x3000u
#define RT2870_FW_SLICE_LEN 4096u

static inline int rt2870_fw_slice(uint16_t chipset, size_t fw_len,
                                  size_t *offset, size_t *length)
{
    if (fw_len != 4096 && fw_len != 8192)
        return -1;
    if (chipset == 0x2860 || chipset == 0x2872 || chipset == 0x3070) {
        *offset = 0;
    } else {
        if (fw_len < 8192)
            return -1; /* RT2870 needs the second half */
        *offset = 4096;
    }
    *length = RT2870_FW_SLICE_LEN;
    return 0;
}
#endif
