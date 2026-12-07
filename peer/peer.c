/*
 * peer/peer.c  –  Emes Peer
 *
 * Architecture:
 *   main thread     →  reads emes.conf (+ optional CLI port override),
 *                       inits crypto, binds/listens on our PORT, runs CLI
 *   accept_thread   →  blocks on accept(); for every inbound connection,
 *                       performs the handshake as RESPONDER, then spawns
 *                       a conn_thread
 *   conn_thread(s)  →  one per connection (inbound OR outbound); receives
 *                       & decrypts messages and prints them
 *
 *   All access to the connection table and crypto context is protected
 *   by g_mutex.
 *
 * Peer model:
 *   There is no "client" or "server" anymore.  Every running emes_peer
 *   listens on its own port AND can dial out to any other peer.  Two
 *   peers on the SAME machine (e.g. two WSL2 terminals, both 127.0.0.1)
 *   just need DIFFERENT ports:
 *
 *     # terminal 1
 *     ./emes_peer 6001
 *
 *     # terminal 2
 *     ./emes_peer 6002
 *     > connect 127.0.0.1 6001
 *
 *   con_is_self() only rejects a connect attempt that targets this
 *   peer's OWN <ip>:<port> – same IP with a different port is fine.
 *
 * Wire format:
 *   [ 4-byte network-order length ][ <length> bytes of ciphertext ]
 *
 * Handshake (first exchange after TCP connect, regardless of who
 * dialled whom):
 *   Initiator → Responder : 4-byte protocol magic (EMES_MAGIC_TCP/_UDP)
 *   Responder → Initiator : 1 byte  0x01 (OK) or 0xFF (reject)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "../config/config.h"
#include "../cons/constraints.h"
#include "../crypto/crypto.h"
#include "peer.h"

/* ---- Globals (all access via g_mutex) ---- */
static EamesConfig     g_cfg;
static CryptoCtx       g_crypto;
static int             g_listen_fd = -1;
static pthread_mutex_t g_mutex     = PTHREAD_MUTEX_INITIALIZER;

/* ---- Per-connection thread argument ---- */
typedef struct {
    int  fd;
    char ip[INET_ADDRSTRLEN];
    int  port;
} ConnArg;

/* ================================================================
 *  Utility: hex-dump the first <=64 bytes of a buffer.
 *  Lets you SEE the ciphertext flying over the socket.
 * ================================================================ */
static void hexdump(const char *tag, const uint8_t *data, size_t len) {
    printf("[%-12s] ", tag);
    size_t show = len < 64 ? len : 64;
    for (size_t i = 0; i < show; i++) printf("%02x", data[i]);
    if (len > 64) printf("...");
    printf("  (%zu bytes)\n", len);
}

/* ================================================================
 *  Utility: recv exactly 'n' bytes (handles partial reads)
 * ================================================================ */
static int recv_exact(int fd, void *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, (char *)buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

/* ================================================================
 *  Utility: encrypt and send a plaintext string to a specific fd
 * ================================================================ */
static int emes_send(int fd, const char *text) {
    uint8_t cipher[RECV_BUF * 8];
    size_t  clen;

    pthread_mutex_lock(&g_mutex);
    clen = crypto_encrypt(&g_crypto,
                          (const uint8_t *)text, strlen(text),
                          cipher, sizeof(cipher));
    pthread_mutex_unlock(&g_mutex);

    if (clen == 0) { fprintf(stderr, "[peer] Encryption failed\n"); return -1; }

    hexdump("tx-cipher", cipher, clen);

    uint32_t len_net = htonl((uint32_t)clen);
    if (send(fd, &len_net, 4, 0) < 4)              return -1;
    if (send(fd, cipher, clen, 0) < (ssize_t)clen) return -1;
    return 0;
}

/* ================================================================
 *  Connection handler thread
 *  One of these runs for each connection, whether WE dialled out or
 *  the other peer dialled in.
 * ================================================================ */
static void *conn_thread(void *arg) {
    ConnArg *ca  = (ConnArg *)arg;
    int      fd  = ca->fd;
    char     ip[INET_ADDRSTRLEN];
    int      port = ca->port;
    snprintf(ip, sizeof(ip), "%s", ca->ip);
    free(ca);

    uint8_t cipher[RECV_BUF];
    uint8_t plain [RECV_BUF + 1];

    while (1) {
        /* ---- Read 4-byte length header ---- */
        uint32_t len_net = 0;
        if (recv_exact(fd, &len_net, 4) < 0) break;

        uint32_t clen = ntohl(len_net);
        if (clen == 0 || clen > sizeof(cipher)) {
            fprintf(stderr, "[peer] Bad length %u from %s:%d\n", clen, ip, port);
            break;
        }

        /* ---- Read ciphertext ---- */
        if (recv_exact(fd, cipher, clen) < 0) break;

        hexdump("rx-cipher", cipher, clen);

        /* ---- Decrypt ---- */
        pthread_mutex_lock(&g_mutex);
        size_t plen = crypto_decrypt(&g_crypto, cipher, clen, plain, sizeof(plain) - 1);
        pthread_mutex_unlock(&g_mutex);

        plain[plen] = '\0';
        printf("\n[%s:%d] \"%s\"\n> ", ip, port, plain);
        fflush(stdout);
    }

    printf("\n[peer] %s:%d disconnected.\n> ", ip, port);
    fflush(stdout);

    pthread_mutex_lock(&g_mutex);
    con_remove_connection(fd);
    pthread_mutex_unlock(&g_mutex);
    close(fd);
    return NULL;
}

/* ================================================================
 *  Handshake as RESPONDER (someone connected to US)
 *
 *  Reads the peer's protocol magic and replies with ack/reject.
 *  Returns 0 on success, -1 if rejected.
 * ================================================================ */
static int handshake_as_responder(int fd, const char *peer_ip) {
    /* Step 1: connection table capacity */
    pthread_mutex_lock(&g_mutex);
    int full = (con_count_active() >= MAX_CONNECTIONS);
    pthread_mutex_unlock(&g_mutex);
    if (full) {
        printf("[con] REJECTED %s – connection table full.\n", peer_ip);
        uint8_t rej = EMES_ACK_REJECT;
        send(fd, &rej, 1, 0);
        return -1;
    }

    /* Step 2: read peer's protocol magic */
    uint32_t magic = 0;
    if (recv_exact(fd, &magic, 4) < 0) return -1;
    magic = ntohl(magic);

    Protocol peer_proto = (magic == EMES_MAGIC_TCP) ? PROTO_TCP : PROTO_UDP;
    if (!con_protocol_match(peer_proto, g_cfg.protocol)) {
        printf("[con] REJECTED %s – protocol mismatch (peer=%s, us=%s)\n",
               peer_ip,
               protocol_str(peer_proto),
               protocol_str(g_cfg.protocol));
        uint8_t rej = EMES_ACK_REJECT;
        send(fd, &rej, 1, 0);
        return -1;
    }

    /* Step 3: accept */
    uint8_t ack = EMES_ACK_OK;
    send(fd, &ack, 1, 0);
    printf("[con] ACCEPTED %s – protocol %s OK.\n",
           peer_ip, protocol_str(g_cfg.protocol));
    return 0;
}

/* ================================================================
 *  Handshake as INITIATOR (WE connected to someone)
 *
 *  Sends our protocol magic and waits for ack/reject.
 *  Returns 0 on success, -1 if rejected.
 * ================================================================ */
static int handshake_as_initiator(int fd, const char *peer_label) {
    uint32_t magic = htonl(g_cfg.protocol == PROTO_TCP ? EMES_MAGIC_TCP : EMES_MAGIC_UDP);
    if (send(fd, &magic, 4, 0) < 4) return -1;

    uint8_t ack = 0;
    if (recv(fd, &ack, 1, 0) <= 0) return -1;

    if (ack != EMES_ACK_OK) {
        printf("[peer] %s rejected our connection (protocol mismatch or table full).\n",
               peer_label);
        return -1;
    }
    printf("[peer] Handshake with %s OK  (protocol: %s)\n",
           peer_label, protocol_str(g_cfg.protocol));
    return 0;
}

/* ================================================================
 *  Accept loop – runs in a background thread
 *  Handles every INBOUND connection to our listening port.
 * ================================================================ */
static void *accept_thread(void *arg) {
    (void)arg;
    struct sockaddr_in peer;
    socklen_t          plen = sizeof(peer);

    while (1) {
        int cfd = accept(g_listen_fd, (struct sockaddr *)&peer, &plen);
        if (cfd < 0) {
            if (errno == EINVAL || errno == EBADF) break; /* socket closed */
            perror("[peer] accept");
            continue;
        }

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &peer.sin_addr, ip, sizeof(ip));
        int port = ntohs(peer.sin_port);
        printf("\n[peer] Incoming connection from %s:%d\n", ip, port);

        if (handshake_as_responder(cfd, ip) < 0) { close(cfd); printf("> "); fflush(stdout); continue; }

        pthread_mutex_lock(&g_mutex);
        con_add_connection(ip, port, cfd);
        pthread_mutex_unlock(&g_mutex);

        ConnArg *ca = malloc(sizeof(*ca));
        ca->fd   = cfd;
        ca->port = port;
        snprintf(ca->ip, sizeof(ca->ip), "%s", ip);

        pthread_t tid;
        pthread_create(&tid, NULL, conn_thread, ca);
        pthread_detach(tid);

        printf("> ");
        fflush(stdout);
    }
    return NULL;
}

/* ================================================================
 *  CLI: "connect <ip> <port>"  –  open an OUTBOUND connection to
 *  another peer.
 * ================================================================ */
static void do_connect(const char *raw_ip, int port) {
    char ip[INET_ADDRSTRLEN] = {0};
    snprintf(ip, sizeof(ip), "%.*s", INET_ADDRSTRLEN - 1, raw_ip);

    if (port <= 0 || port > 65535) {
        printf("[peer] Invalid port: %d\n", port);
        return;
    }

    /* Refuse to connect to OUR OWN <ip>:<port> */
    if (con_is_self(ip, port, g_cfg.port)) {
        printf("[con] REJECTED – %s:%d is this peer's own listening address.\n", ip, port);
        return;
    }

    printf("[peer] Connecting to %s:%d ...\n", ip, port);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return; }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1) {
        fprintf(stderr, "[peer] Invalid IP: %s\n", ip);
        close(fd); return;
    }
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[peer] connect"); close(fd); return;
    }

    char label[64];
    snprintf(label, sizeof(label), "%s:%d", ip, port);
    if (handshake_as_initiator(fd, label) < 0) { close(fd); return; }

    pthread_mutex_lock(&g_mutex);
    int idx = con_add_connection(ip, port, fd);
    pthread_mutex_unlock(&g_mutex);

    if (idx < 0) { printf("[con] Connection table full\n"); close(fd); return; }

    ConnArg *ca = malloc(sizeof(*ca));
    ca->fd   = fd;
    ca->port = port;
    snprintf(ca->ip, sizeof(ca->ip), "%s", ip);

    pthread_t tid;
    pthread_create(&tid, NULL, conn_thread, ca);
    pthread_detach(tid);

    printf("[peer] Connection to %s established (slot %d).\n", label, idx);
}

/* ================================================================
 *  Interactive CLI
 * ================================================================ */
static void cli_loop(void) {
    printf("\n+----------------------------------------+\n");
    printf("|   Emes Peer  -  Interactive Shell       |\n");
    printf("+----------------------------------------+\n");
    printf("Listening on 0.0.0.0:%d\n\n", g_cfg.port);
    printf("Commands:\n");
    printf("  list                  - show active connections\n");
    printf("  send <id> <text>      - send encrypted message\n");
    printf("  connect <ip> <port>   - connect to another peer\n");
    printf("  keys                  - show crypto keys\n");
    printf("  quit                  - shutdown\n\n> ");
    fflush(stdout);

    char line[512];
    while (fgets(line, sizeof(line), stdin)) {
        line[strcspn(line, "\n")] = '\0';

        if (strcmp(line, "list") == 0) {
            con_list_connections();

        } else if (strncmp(line, "send ", 5) == 0) {
            int  id = -1;
            char msg[480] = {0};
            if (sscanf(line + 5, "%d %479[^\n]", &id, msg) == 2 &&
                id >= 0 && id < MAX_CONNECTIONS && g_connections[id].active) {
                emes_send(g_connections[id].fd, msg);
            } else {
                printf("Usage: send <slot_id> <text>   (use 'list' for slot IDs)\n");
            }

        } else if (strncmp(line, "connect ", 8) == 0) {
            char ip[64] = {0};
            int  port   = 0;
            if (sscanf(line + 8, "%63s %d", ip, &port) == 2) {
                do_connect(ip, port);
            } else {
                printf("Usage: connect <ip> <port>\n");
            }

        } else if (strcmp(line, "keys") == 0) {
            crypto_print_keys(&g_crypto);

        } else if (strcmp(line, "quit") == 0) {
            printf("[peer] Shutting down.\n");
            close(g_listen_fd);
            exit(0);

        } else if (strlen(line) > 0) {
            printf("Unknown command.  Try: list | send <id> <text> | connect <ip> <port> | keys | quit\n");
        }

        printf("> ");
        fflush(stdout);
    }
}

/* ================================================================
 *  main
 * ================================================================ */
int main(int argc, char *argv[]) {
    printf("==============================================\n");
    printf("   Emes  -  Encrypted Messaging  (Peer)      \n");
    printf("==============================================\n\n");

    /* 1. Load configuration */
    config_load(&g_cfg, CONFIG_FILE);

    /* Optional: ./emes_peer <port>  overrides PORT from emes.conf.
     * This is the easiest way to run several peers on one machine. */
    if (argc >= 2) {
        int p = atoi(argv[1]);
        if (p > 0 && p <= 65535) {
            g_cfg.port = p;
        } else {
            fprintf(stderr, "[peer] Ignoring invalid port argument '%s'\n", argv[1]);
        }
    }

    config_print(&g_cfg);
    printf("\n");

    /* 2. Initialise cryptography */
    crypto_init(&g_crypto, g_cfg.crypto, 0);
    printf("\n");

    /* 3. Create, bind, and listen on our PORT */
    g_listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (g_listen_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(g_listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in sa = {0};
    sa.sin_family      = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port        = htons((uint16_t)g_cfg.port);

    if (bind(g_listen_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        fprintf(stderr, "[peer] Is port %d already in use? Try: ./emes_peer <other_port>\n", g_cfg.port);
        return 1;
    }
    if (listen(g_listen_fd, MAX_CONNECTIONS) < 0) {
        perror("listen"); return 1;
    }

    printf("[peer] Listening on 0.0.0.0:%d\n", g_cfg.port);

    /* 4. Spawn accept loop in background */
    pthread_t atid;
    pthread_create(&atid, NULL, accept_thread, NULL);
    pthread_detach(atid);

    /* 5. Run interactive CLI on main thread */
    cli_loop();
    return 0;
}
