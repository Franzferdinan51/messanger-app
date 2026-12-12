# QuackSecure C client — C99, no dependencies.
# `make test` compiles with -std=c99 -Wall -Wextra -Werror and runs the
# known-answer test binary (spec/vectors.json hard-coded).

CC ?= cc
CFLAGS = -std=c99 -Wall -Wextra -Werror -O2 -Iinclude

LIB_SRC = src/quack_sha256.c \
          src/quack_hmac_sha256.c \
          src/quack_hkdf_sha256.c \
          src/quack_chacha20_poly1305.c \
          src/quack_x25519.c \
          src/quack_client.c

LIB_OBJ = $(LIB_SRC:.c=.o)
TEST_OBJ = test/test_vectors.o
BIN = bin/test_vectors

.PHONY: test clean

test: $(BIN)
	./$(BIN)

$(BIN): $(LIB_OBJ) $(TEST_OBJ)
	mkdir -p bin
	$(CC) $(CFLAGS) -o $@ $(LIB_OBJ) $(TEST_OBJ)

src/%.o: src/%.c include/quack_client.h
	$(CC) $(CFLAGS) -c $< -o $@

test/%.o: test/%.c include/quack_client.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(LIB_OBJ) $(TEST_OBJ)
	rm -rf bin
