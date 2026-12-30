# Cross-build the WinUSB user-mode prototype (mingw-w64).
# On Windows with MSVC: cl /O2 rt2870_usermode.c /link winusb.lib setupapi.lib
CC      = x86_64-w64-mingw32-gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
LDFLAGS ?= -static-libgcc
LIBS    := -lwinusb -lsetupapi

rt2870-usermode.exe: rt2870_usermode.c ../driver/scan_logic.h ../host-test/fw_slice.h
	$(CC) $(CFLAGS) -o $@ rt2870_usermode.c $(LDFLAGS) $(LIBS)

clean:
	rm -f rt2870-usermode.exe
