; =====================================================================
; rt2870-custom.asm
; Clean-room minimal custom firmware prototype for the RT2870F
; (Buffalo WLI-UC-G300N) 8051 MCU.
;
; Copyright (C) 2026 toromame8373
; SPDX-License-Identifier: GPL-3.0-or-later
; This program is free software: you can redistribute it and/or modify
; it under the terms of the GNU General Public License as published by
; the Free Software Foundation, either version 3 of the License, or
; (at your option) any later version. See LICENSE for the full text.
;
; Written from scratch. Only interface facts are used: the vector-slot
; layout, register addresses and command numbers, taken from the
; author's own analysis report of the device. No code bytes or
; instruction sequences from the genuine firmware are reproduced.
;
; Image format (interface facts):
;   - 4096 bytes, loaded by the host driver to 0x3000,
;     MCU code base 0x1000.
;   - Vector table at 0x1000, 3-byte slots, called by the on-chip ROM.
;   - Host MCU commands arrive via a mailbox (see cmd_entry below).
;
; What this firmware does:
;   - Accepts the known host commands, stores their arguments in
;     internal RAM, and ALWAYS releases the mailbox afterwards
;     (including for unknown commands -- a deliberate deviation from
;     the genuine firmware, which leaves unknown commands unreleased
;     and would wedge the host; releasing is safer for experiments).
;   - Drives the LED directly on command 0x50 / 0x56.
;   - Everything else (periodic processing, timers, state machines,
;     power save, BBP agent, autonomous LED blink) is a RET stub:
;     NOT implemented. The host driver does MAC/BBP work itself, so
;     scan/connect may still work, but that is UNCONFIRMED.
;
; Unconfirmed on real hardware (see README.md):
;   - LED output bit choice: bit0 of XDATA 0x0228, mask bit0 of
;     XDATA 0x0229. Chosen for simplicity; may be the wrong bit/pin.
;   - Predicate slot 0x1018 returns carry=1 (benign default guess).
;   - Internal RAM 0x30-0x62 use may collide with ROM state.
;   - ROM helper routines are NOT called (availability unconfirmed);
;     dispatch and mailbox release are implemented here.
; =====================================================================

; ---- internal RAM map (direct addresses) ----
token       EQU 0x30    ; saved CMD_TOKEN
cmd         EQU 0x31    ; saved command byte
arg0        EQU 0x32    ; saved ARG0
arg1        EQU 0x33    ; saved ARG1
led_on      EQU 0x34    ; logical LED state: 0=off, 1=on
pol_act     EQU 0x35    ; polarity inversion from cmd 0x54 ARG0 bit2
pol_flag    EQU 0x36    ; polarity inversion from cmd 0x51 ARG1 != 0
led_shadow  EQU 0x37    ; last value written to XDATA 0x0228
tmp         EQU 0x38    ; scratch
ledmode     EQU 0x39    ; ARG0 of last cmd 0x50
status0     EQU 0x3A    ; ARG0 of last cmd 0x56
status1     EQU 0x3B    ; ARG1 of last cmd 0x56
; argument pairs for the store-only commands, 0x40..0x5F (see handlers)
; unknown command record: 0x60=cmd, 0x61=arg0, 0x62=arg1

        ORG 0x1000

; ---- vector table: 3-byte slots, called by ROM ----
; 0x1000 unused slot: return immediately (genuine image has filler
; here; a RET is the safe choice if ROM ever calls it).
vec_unused:     RET
                NOP
                NOP
vec_periodic:   LJMP stub_ret       ; 0x1003 periodic processing: stub
vec_periodic2:  LJMP stub_ret       ; 0x1006 periodic processing 2: stub
vec_cmd:        LJMP cmd_entry      ; 0x1009 host MCU command entry
vec_100c:       LJMP stub_ret       ; 0x100C: stub
vec_timer:      LJMP stub_ret       ; 0x100F timer: stub (no LED timer)
vec_1012:       LJMP stub_ret       ; 0x1012: stub
vec_led_out:    LJMP led_output     ; 0x1015 LED output / power: re-apply
vec_predicate:  LJMP predicate      ; 0x1018 predicate, carry = result
                NOP                 ; 0x101B pad (next slot is 0x101C)
vec_sm1:        LJMP stub_ret       ; 0x101C state machine: stub
vec_sm2:        LJMP stub_ret       ; 0x101F state machine: stub
vec_led_sm:     LJMP stub_ret       ; 0x1022 LED state machine: stub
vec_led_cfg:    LJMP stub_ret       ; 0x1025 LED config select: stub

; ---- safe stub for every unimplemented slot ----
stub_ret:
                RET

; ---- predicate slot ----
; Genuine firmware returns a success flag in carry. We have no state
; to judge, so return carry=1 as a benign default. UNCONFIRMED: if
; ROM treats carry=1 as "busy/error", this may need flipping.
predicate:
                SETB C
                RET

; ---- LED output slot (0x1015) ----
; Re-apply the current logical LED state to the output register.
; Idempotent; no power-save handling (unimplemented).
led_output:
                LCALL drive_led
                RET

; =====================================================================
; Host MCU command entry (vector 0x1009)
;
; Mailbox interface facts:
;   XDATA 0x0414 bit7  command pending (0 = nothing to do, just RET)
;   XDATA 0x7012       CMD_TOKEN
;   XDATA 0x0404       command byte (HOST_CMD_CSR low)
;   XDATA 0x7010       ARG0
;   XDATA 0x7011       ARG1
; =====================================================================
cmd_entry:
                MOV DPTR, #0x0414
                MOVX A, @DPTR
                JNB ACC.7, no_cmd_jump  ; nothing pending (via trampoline)
                LJMP cmd_body
no_cmd_jump:    LJMP no_command
cmd_body:
                MOV DPTR, #0x7012       ; token
                MOVX A, @DPTR
                MOV token, A
                MOV DPTR, #0x0404       ; command byte
                MOVX A, @DPTR
                MOV cmd, A
                MOV DPTR, #0x7010       ; ARG0
                MOVX A, @DPTR
                MOV arg0, A
                MOV DPTR, #0x7011       ; ARG1
                MOVX A, @DPTR
                MOV arg1, A

; ---- dispatch on the command byte ----
                MOV A, cmd
                CJNE A, #0x31, d_next1
                LJMP h_store_40         ; 0x31 WAKEUP: store only
d_next1:        CJNE A, #0x36, d_next2
                LJMP h_store_42         ; 0x36: store only
d_next2:        CJNE A, #0x50, d_next3
                LJMP h_led              ; 0x50 LED on/off
d_next3:        CJNE A, #0x51, d_next4
                LJMP h_led_pol_flag     ; 0x51 LED polarity flag
d_next4:        CJNE A, #0x52, d_next5
                LJMP h_store_46         ; 0x52 LED_AG_CONF: store only
d_next5:        CJNE A, #0x53, d_next6
                LJMP h_store_48         ; 0x53 LED_ACT_CONF: store only
d_next6:        CJNE A, #0x54, d_next7
                LJMP h_led_polarity     ; 0x54 LED_POLARITY
d_next7:        CJNE A, #0x55, d_next8
                LJMP h_store_4c         ; 0x55 LED系: store only
d_next8:        CJNE A, #0x56, d_next9
                LJMP h_led_status       ; 0x56 LED output / STATUS
d_next9:        CJNE A, #0x64, d_next10
                LJMP h_store_4e         ; 0x64: store only
d_next10:       CJNE A, #0x65, d_next11
                LJMP h_store_50         ; 0x65: store only
d_next11:       CJNE A, #0x66, d_next12
                LJMP h_store_52         ; 0x66: store only
d_next12:       CJNE A, #0x72, d_next13
                LJMP h_store_54         ; 0x72 BOOT_SIGNAL: store only
d_next13:       CJNE A, #0x73, d_next14
                LJMP h_store_56         ; 0x73: store only
d_next14:       CJNE A, #0x74, d_next15
                LJMP h_store_58         ; 0x74 BBP agent系: store only
d_next15:       CJNE A, #0x80, d_next16
                LJMP h_store_5a         ; 0x80: store only
d_next16:       CJNE A, #0x90, d_next17
                LJMP h_store_5c         ; 0x90: store only
d_next17:       CJNE A, #0x91, h_unknown
                LJMP h_store_5e         ; 0x91: store only

; Unknown command: record it, then still release the mailbox.
; (Deliberate deviation from the genuine firmware, which does not
; release and leaves the host unable to send further commands.)
h_unknown:
                MOV A, cmd
                MOV 0x60, A
                MOV R0, #0x61
                LJMP store_pair

no_command:
                RET

; ---- store-only handlers: save ARG0/ARG1 pair, then release ----
h_store_40:     MOV R0, #0x40           ; cmd 0x31
                LJMP store_pair
h_store_42:     MOV R0, #0x42           ; cmd 0x36
                LJMP store_pair
h_store_46:     MOV R0, #0x46           ; cmd 0x52 LED_AG_CONF
                LJMP store_pair
h_store_48:     MOV R0, #0x48           ; cmd 0x53 LED_ACT_CONF
                LJMP store_pair
h_store_4c:     MOV R0, #0x4C           ; cmd 0x55
                LJMP store_pair
h_store_4e:     MOV R0, #0x4E           ; cmd 0x64
                LJMP store_pair
h_store_50:     MOV R0, #0x50           ; cmd 0x65
                LJMP store_pair
h_store_52:     MOV R0, #0x52           ; cmd 0x66
                LJMP store_pair
h_store_54:     MOV R0, #0x54           ; cmd 0x72 BOOT_SIGNAL
                LJMP store_pair
h_store_56:     MOV R0, #0x56           ; cmd 0x73
                LJMP store_pair
h_store_58:     MOV R0, #0x58           ; cmd 0x74
                LJMP store_pair
h_store_5a:     MOV R0, #0x5A           ; cmd 0x80
                LJMP store_pair
h_store_5c:     MOV R0, #0x5C           ; cmd 0x90
                LJMP store_pair
h_store_5e:     MOV R0, #0x5E           ; cmd 0x91
                LJMP store_pair

store_pair:
                MOV A, arg0
                MOV @R0, A
                INC R0
                MOV A, arg1
                MOV @R0, A
                LJMP release_mailbox

; ---- cmd 0x50: LED ----
; ARG0 = ledmode (stored), ARG1: 0x20 = on, 0x00 = off in our driver.
; Any nonzero ARG1 is treated as "on". Unlike the genuine firmware
; (which only arms a blink timer), we drive the LED immediately.
h_led:
                MOV A, arg0
                MOV ledmode, A
                MOV A, arg1
                JZ led_set_off
                MOV led_on, #0x01
                LJMP led_apply
led_set_off:
                MOV led_on, #0x00
led_apply:
                LCALL drive_led
                LJMP release_mailbox

; ---- cmd 0x51: LED polarity flag ----
; pol_flag = (ARG1 != 0); used as an extra inversion in drive_led.
h_led_pol_flag:
                MOV A, arg0
                MOV 0x44, A
                MOV A, arg1
                MOV 0x45, A
                JZ pol_flag_clear
                MOV pol_flag, #0x01
                LJMP pol_flag_apply
pol_flag_clear:
                MOV pol_flag, #0x00
pol_flag_apply:
                LCALL drive_led
                LJMP release_mailbox

; ---- cmd 0x54: LED_POLARITY ----
; Store the pair; pol_act = ARG0 bit2 (POLARITY_ACT), applied as an
; inversion in drive_led. Re-drive so a polarity change takes effect
; immediately even if the LED is already on.
h_led_polarity:
                MOV A, arg0
                MOV 0x4A, A
                MOV A, arg1
                MOV 0x4B, A
                MOV A, arg0
                ANL A, #0x04
                JZ pol_act_clear
                MOV pol_act, #0x01
                LJMP pol_act_apply
pol_act_clear:
                MOV pol_act, #0x00
pol_act_apply:
                LCALL drive_led
                LJMP release_mailbox

; ---- cmd 0x56: LED output / STATUS ----
; Write ARG0/ARG1 to STATUS XDATA 0x7018/0x7019 and reflect to the
; LED output. Reflection rule (UNCONFIRMED): nonzero ARG0 = on.
h_led_status:
                MOV A, arg0
                MOV status0, A
                MOV DPTR, #0x7018
                MOVX @DPTR, A
                MOV A, arg1
                MOV status1, A
                MOV DPTR, #0x7019
                MOVX @DPTR, A
                MOV A, arg0
                JZ status_off
                MOV led_on, #0x01
                LJMP status_apply
status_off:
                MOV led_on, #0x00
status_apply:
                LCALL drive_led
                LJMP release_mailbox

; =====================================================================
; drive_led: physical output = led_on XOR pol_act XOR pol_flag,
; written to bit0 of XDATA 0x0228 (output), with bit0 of
; XDATA 0x0229 (direction/mask) set. Other bits are preserved via
; read-modify-write. The bit choice is UNCONFIRMED on real hardware.
; =====================================================================
drive_led:
                MOV A, led_on
                XRL A, pol_act
                XRL A, pol_flag
                ANL A, #0x01
                MOV tmp, A
                MOV DPTR, #0x0228       ; LED output register
                MOVX A, @DPTR
                ANL A, #0xFE            ; clear bit0, keep the rest
                ORL A, tmp              ; insert new bit0
                MOVX @DPTR, A
                MOV led_shadow, A
                MOV DPTR, #0x0229       ; direction/mask register
                MOVX A, @DPTR
                ORL A, #0x01            ; enable bit0 as output
                MOVX @DPTR, A
                RET

; =====================================================================
; release_mailbox: mandatory tail for EVERY command, known or not.
;   XDATA 0x0414 = 0x80   clear command-pending
;   XDATA 0x7013 = 0      release OWNER so the host can send again
;   if token != 0xFF: XDATA 0x7025 |= 1   notify host
; (Token 0xFF means "no completion notification wanted", used by our
; driver for LED commands.) Implemented here directly; no ROM calls.
; =====================================================================
release_mailbox:
                MOV DPTR, #0x0414
                MOV A, #0x80
                MOVX @DPTR, A
                MOV DPTR, #0x7013
                CLR A
                MOVX @DPTR, A
                MOV A, token
                CJNE A, #0xFF, notify_host
                RET
notify_host:
                MOV DPTR, #0x7025
                MOVX A, @DPTR
                ORL A, #0x01
                MOVX @DPTR, A
                RET

; End of code. The build script pads the image to exactly 4096 bytes
; with 0x00. Nothing beyond this point is executed.
