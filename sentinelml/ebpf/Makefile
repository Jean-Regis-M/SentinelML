# SentinelML eBPF Probes Makefile
# Compiles kernel C probes into BPF bytecode using LLVM/Clang
# © 2026 SentinelML Authors

TARGET := sentinel_bpf
PROBES_DIR := probes
HEADERS_DIR := headers
OUTPUT_DIR := build

BPF_OBJ := $(OUTPUT_DIR)/$(TARGET).bpf.o

CC := clang
CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_x86 \
		-I$(HEADERS_DIR) \
		-I/usr/include/$(shell uname -m)-linux-gnu \
		-I/usr/include

.PHONY: all clean compile-check

all: $(BPF_OBJ)

$(OUTPUT_DIR):
	mkdir -p $(OUTPUT_DIR)

$(BPF_OBJ): $(PROBES_DIR)/sentinel_main.c $(HEADERS_DIR)/sentinel_common.h | $(OUTPUT_DIR)
	$(CC) $(CFLAGS) -c $< -o $@
	@echo "[+] Compiled eBPF bytecode: $@"

compile-check: $(PROBES_DIR)/sentinel_main.c
	$(CC) -target bpf -E -v $< -I$(HEADERS_DIR) > /dev/null

clean:
	rm -rf $(OUTPUT_DIR)
