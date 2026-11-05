CC      = gcc
CFLAGS  = -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Wall -Wextra -Wconversion -fstack-protector-strong -D_FORTIFY_SOURCE=2 -O2 -Iinclude
LDLIBS  = -lsodium

SRC = src/main.c src/crypto.c src/storage.c src/entries.c src/term.c
OBJ = $(SRC:.c=.o)
BIN = pwman

.PHONY: all clean

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $(OBJ) $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(BIN)
	rm -f vault.bin vault.bin.tmp-*
