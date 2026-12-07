# ============================================================
#  Emes Makefile
#  Builds: peer/emes_peer  (one binary - every node is a peer)
#
#  Usage:
#    make                 - build emes_peer
#    make clean           - remove binary
#    make run             - run on the default port from emes.conf
#    make run PORT=6001   - run on a specific port (overrides emes.conf)
#
#  Local (single-machine / WSL2) testing:
#    make
#    cd peer && cp ../emes.conf .
#    ./emes_peer 6001        # terminal 1
#    ./emes_peer 6002        # terminal 2
#    (in terminal 2)  > connect 127.0.0.1 6001
# ============================================================

CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -pthread -std=c11
LDFLAGS = -pthread

SRCS = config/config.c       \
       cons/constraints.c     \
       crypto/aes/aes.c      \
       crypto/rsa/rsa.c      \
       crypto/crypto.c       \
       peer/peer.c

BIN = peer/emes_peer

.PHONY: all clean run

all: $(BIN)
	@echo ""
	@echo "  Built: $(BIN)"
	@echo ""
	@echo "  Run:   cd peer && cp ../emes.conf . && ./emes_peer [port]"
	@echo ""

$(BIN): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $(SRCS) $(LDFLAGS)

clean:
	rm -f $(BIN)

run: $(BIN)
	cd peer && cp -n ../emes.conf . 2>/dev/null; ./emes_peer $(PORT)
