CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -D_GNU_SOURCE
PYTHON ?= python3
PREFIX ?= /usr/local

BIN := bin/ramfence-scan

.PHONY: all scanner test clean install uninstall

all: scanner

scanner: $(BIN)

$(BIN): csrc/ramfence_scan.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< -o $@

test: $(BIN)
	./$(BIN) --self-test
	PYTHONPATH=src $(PYTHON) -W error -m unittest discover -s tests -p 'test_*.py' -v

install: $(BIN)
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/ramfence
	install -m 755 $(BIN) $(DESTDIR)$(PREFIX)/bin/ramfence-scan
	rm -rf $(DESTDIR)$(PREFIX)/lib/ramfence/ramfence
	cp -R src/ramfence $(DESTDIR)$(PREFIX)/lib/ramfence/ramfence
	printf '#!/bin/sh\nPYTHONPATH="%s/lib/ramfence:$${PYTHONPATH:-}" exec %s -m ramfence "$$@"\n' \
		"$(PREFIX)" "$(PYTHON)" > $(DESTDIR)$(PREFIX)/bin/ramfence
	chmod 755 $(DESTDIR)$(PREFIX)/bin/ramfence

uninstall:
	rm -rf $(DESTDIR)$(PREFIX)/bin/ramfence $(DESTDIR)$(PREFIX)/bin/ramfence-scan $(DESTDIR)$(PREFIX)/lib/ramfence

clean:
	rm -rf bin build dist src/*.egg-info
