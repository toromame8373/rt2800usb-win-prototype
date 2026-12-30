CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
test: test_fw_slice test_scan_logic
	./test_fw_slice
	./test_scan_logic
test_fw_slice: test_fw_slice.c fw_slice.h
	$(CC) $(CFLAGS) -o $@ test_fw_slice.c
test_scan_logic: test_scan_logic.c ../driver/scan_logic.h
	$(CC) $(CFLAGS) -o $@ test_scan_logic.c
clean:
	rm -f test_fw_slice test_scan_logic
.PHONY: test clean
