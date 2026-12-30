/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <assert.h>
#include <stdio.h>
#include "fw_slice.h"

int main(void)
{
    size_t off = 0, len = 0;
    /* RT2870 (WLI-UC-G300N): second half of the 8 KiB image */
    assert(rt2870_fw_slice(0x2870, 8192, &off, &len) == 0);
    assert(off == 4096 && len == 4096);
    assert(rt2870_fw_slice(0x2870, 4096, &off, &len) != 0);
    /* RT3070: first half */
    assert(rt2870_fw_slice(0x3070, 4096, &off, &len) == 0);
    assert(off == 0 && len == 4096);
    /* invalid sizes rejected */
    assert(rt2870_fw_slice(0x2870, 0, &off, &len) != 0);
    assert(rt2870_fw_slice(0x2870, 8191, &off, &len) != 0);
    printf("fw_slice: all tests passed (base=0x%x)\n", RT2870_FW_IMAGE_BASE);
    return 0;
}
