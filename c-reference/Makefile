CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -O2
LDFLAGS = -lm

.PHONY: all test clean

all: memscan

memscan: memscan.c entropy.c entropy.h
	$(CC) $(CFLAGS) -o memscan memscan.c entropy.c $(LDFLAGS)

test: tests/test_entropy.c entropy.c entropy.h
	$(CC) $(CFLAGS) -o tests/test_entropy tests/test_entropy.c entropy.c $(LDFLAGS)
	./tests/test_entropy

clean:
	rm -f memscan tests/test_entropy
