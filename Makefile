CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE
LDFLAGS ?= -pthread
PYTHON ?= python3
PREFIX ?= /usr/local

ARCH := $(shell uname -m)
LANE7_FLAGS := $(if $(filter x86_64,$(ARCH)),-msse4.2 -mavx2,)

BIN_SCAN      := bin/ramfence-scan
BIN_LANE7     := bin/ramfence-lane7-test
BIN_LANE7_LZ4 := bin/ramfence-lane7-lz4-test

.PHONY: all scanner lane7-test lane7-lz4-test test bench-lane7 bench-lane7-lz4 clean install uninstall

all: scanner lane7-test lane7-lz4-test

scanner: $(BIN_SCAN)

lane7-test: $(BIN_LANE7)

lane7-lz4-test: $(BIN_LANE7_LZ4)

$(BIN_SCAN): csrc/ramfence_scan.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

$(BIN_LANE7): csrc/ramfence_lane7_test.c kmod/ramfence_lane7_core.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LANE7_FLAGS) $< -o $@

$(BIN_LANE7_LZ4): csrc/ramfence_lane7_lz4_test.c csrc/mini_lz4.h kmod/ramfence_lane7_core.h kmod/ramfence_lane7_slab.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LANE7_FLAGS) $< -o $@ $(LDFLAGS)

test: $(BIN_SCAN) $(BIN_LANE7) $(BIN_LANE7_LZ4)
	./$(BIN_SCAN) --self-test
	./$(BIN_LANE7)
	./$(BIN_LANE7_LZ4)
	PYTHONPATH=src $(PYTHON) -W error -m unittest discover -s tests -p 'test_*.py' -v

bench-lane7: $(BIN_LANE7)
	./$(BIN_LANE7) --bench

bench-lane7-lz4: $(BIN_LANE7_LZ4)
	./$(BIN_LANE7_LZ4) --bench

install: $(BIN_SCAN)
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/ramfence
	install -m 755 $(BIN_SCAN) $(DESTDIR)$(PREFIX)/bin/ramfence-scan
	rm -rf $(DESTDIR)$(PREFIX)/lib/ramfence/ramfence
	cp -R src/ramfence $(DESTDIR)$(PREFIX)/lib/ramfence/ramfence
	printf '#!/bin/sh\n_SELF_DIR="$$(CDPATH= cd -- "$$(dirname -- "$$0")" && pwd)"\nPYTHONPATH="$${_SELF_DIR}/../lib/ramfence:%s/lib/ramfence:$${PYTHONPATH:-}" exec %s -m ramfence "$$@"\n' \
		"$(PREFIX)" "$(PYTHON)" > $(DESTDIR)$(PREFIX)/bin/ramfence
	chmod 755 $(DESTDIR)$(PREFIX)/bin/ramfence

uninstall:
	rm -rf $(DESTDIR)$(PREFIX)/bin/ramfence $(DESTDIR)$(PREFIX)/bin/ramfence-scan $(DESTDIR)$(PREFIX)/lib/ramfence

clean:
	rm -rf bin build dist src/*.egg-info
