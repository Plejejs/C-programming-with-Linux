CC = gcc
CFLAGS = -Wall -Wextra -O2 -g -D_GNU_SOURCE
LIBS = -lsodium

SRC = $(wildcard src/*.c)
OBJ = $(SRC:src/%.c=build/%.o)

cchat: $(OBJ)
	$(CC) -o $@ $(OBJ) $(LIBS)

build/%.o: src/%.c src/chat.h
	@mkdir -p build
	$(CC) $(CFLAGS) -c $< -o $@

test: build/frame.o build/crypto.o tests/test.c
	$(CC) $(CFLAGS) -Isrc -o build/test tests/test.c build/frame.o build/crypto.o $(LIBS)
	./build/test

clean:
	rm -rf build cchat

.PHONY: test clean
