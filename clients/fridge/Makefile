# FridgePad - QuackSecure transport client (POSIX C99, no curses)
CC      ?= cc
CFLAGS  ?= -std=c99 -Wall -Wextra -Werror -O2
PREFIX  ?= /usr/local

all: fridgepad

fridgepad: fridgepad.c
	$(CC) $(CFLAGS) -o fridgepad fridgepad.c

test: fridgepad
	@./fridgepad --demo | grep -q "DEMO OK" \
		&& echo "fridgepad test: PASS (DEMO OK)" \
		|| { echo "fridgepad test: FAIL (DEMO OK not found)"; exit 1; }

install: fridgepad
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 0755 fridgepad $(DESTDIR)$(PREFIX)/bin/fridgepad

clean:
	rm -f fridgepad

.PHONY: all test install clean
