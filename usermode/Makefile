# Cross-build the WinUSB user-mode prototype (mingw-w64).
# On Windows with MSVC: cl /O2 rt2870_usermode.c /link winusb.lib setupapi.lib
CC      = x86_64-w64-mingw32-gcc
CFLAGS  ?= -O2 -Wall -Wextra -std=c11
LDFLAGS ?= -static-libgcc
LIBS    := -lwinusb -lsetupapi -lbcrypt

all: rt2870-usermode.exe rt2870-gui.exe

rt2870-usermode.exe: rt2870_usermode.c connect.h crypto.h sae.h ../driver/scan_logic.h ../host-test/fw_slice.h
	$(CC) $(CFLAGS) -o $@ rt2870_usermode.c $(LDFLAGS) $(LIBS)

rt2870-gui.exe: gui.c rt2870_usermode.c connect.h crypto.h sae.h ../driver/scan_logic.h ../host-test/fw_slice.h
	$(CC) $(CFLAGS) -mwindows -o $@ gui.c $(LDFLAGS) $(LIBS) -lcomctl32

clean:
	rm -f rt2870-usermode.exe rt2870-gui.exe
