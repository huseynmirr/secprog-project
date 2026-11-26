CC      = gcc
CFLAGS  = -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -Wconversion -fstack-protector-strong -D_FORTIFY_SOURCE=2 -O2 -Iinclude
LDLIBS  = -lsodium

LIB_SRC  = src/crypto.c src/storage.c src/entries.c src/term.c src/validate.c src/pwlog.c src/secmem.c
LIB_OBJ  = $(LIB_SRC:.c=.o)
SRC      = src/main.c $(LIB_SRC)
OBJ      = $(SRC:.c=.o)
BIN      = pwman

TEST_BIN = tests/test_unit
TEST_OBJ = tests/test_unit.o

.PHONY: all clean test

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

tests/test_unit.o: tests/test_unit.c
	$(CC) $(CFLAGS) -Itests -c $< -o $@

$(TEST_BIN): $(TEST_OBJ) $(LIB_OBJ)
	$(CC) $(CFLAGS) -o $@ $(TEST_OBJ) $(LIB_OBJ) $(LDLIBS)

# `make test` builds and runs the unit test binary, then (if pwman has
# been built) runs the CLI-level integration script too. Both must pass.
test: $(TEST_BIN) $(BIN)
	./$(TEST_BIN)
	cd tests && ./test_cli.sh

clean:
	rm -f $(OBJ) $(BIN) $(TEST_OBJ) $(TEST_BIN)
	rm -f vault.bin vault.bin.tmp-* pwman.log
	rm -f tests/*.bin tests/*.log
