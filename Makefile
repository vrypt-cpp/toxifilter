# ToxiFilter — Makefile
# Usage:
#   make              → build all
#   make example      → build example binary
#   make benchmark    → build benchmark
#   make test         → build and run unit tests
#   make clean        → remove build artifacts

CC      = gcc
CFLAGS  = -O2 -Wall -Wextra -std=c99 -I include
CFLAGS_DBG = -O0 -g -Wall -std=c99 -I include

SRC     = src/toxifilter.c src/ac.c src/normalize.c src/heuristics.c

.PHONY: all example benchmark test clean

all: example benchmark test

# ── Example ────────────────────────────────────────────────────────────────
example: $(SRC) examples/example.c
	$(CC) $(CFLAGS) $(SRC) examples/example.c -o example
	@echo "[+] Built: ./example"

# ── Benchmark ──────────────────────────────────────────────────────────────
benchmark: $(SRC) tests/benchmark.c
	$(CC) $(CFLAGS) $(SRC) tests/benchmark.c -o benchmark
	@echo "[+] Built: ./benchmark"

# ── Unit Tests ─────────────────────────────────────────────────────────────
test: $(SRC) tests/test_toxifilter.c
	$(CC) $(CFLAGS_DBG) $(SRC) tests/test_toxifilter.c -o test_runner
	@echo "[+] Running tests..."
	@./test_runner

# ── Static library ─────────────────────────────────────────────────────────
libtoxifilter.a: $(SRC)
	$(CC) $(CFLAGS) -c src/toxifilter.c  -o _toxifilter.o
	$(CC) $(CFLAGS) -c src/ac.c          -o _ac.o
	$(CC) $(CFLAGS) -c src/normalize.c   -o _normalize.o
	$(CC) $(CFLAGS) -c src/heuristics.c  -o _heuristics.o
	ar rcs libtoxifilter.a _toxifilter.o _ac.o _normalize.o _heuristics.o
	rm -f _*.o
	@echo "[+] Built: libtoxifilter.a"

clean:
	rm -f example benchmark test_runner libtoxifilter.a _*.o
