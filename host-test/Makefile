CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2
test: test_fw_slice test_scan_logic test_crypto_sae
	./test_fw_slice
	./test_scan_logic
	./test_crypto_sae
test_fw_slice: test_fw_slice.c fw_slice.h
	$(CC) $(CFLAGS) -o $@ test_fw_slice.c
test_scan_logic: test_scan_logic.c ../driver/scan_logic.h
	$(CC) $(CFLAGS) -o $@ test_scan_logic.c
test_crypto_sae: test_crypto_sae.c ../usermode/crypto.h ../usermode/sae.h
	$(CC) $(CFLAGS) -o $@ test_crypto_sae.c
clean:
	rm -f test_fw_slice test_scan_logic test_crypto_sae
.PHONY: test clean
