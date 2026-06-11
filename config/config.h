/*
 * config/config.h  –  Emes configuration loader
 *
 * Reads emes.conf before any socket or crypto code runs.
 * Think of this as the "settings panel" that every other module
 * consults to know what protocol, cipher, and port to use.
 *
 * NOTE on the peer model:
 *   Emes no longer has a "server" and a "client" – every node is a
 *   PEER.  Each peer LISTENS on its own PORT (for inbound connections)
 *   and can also CONNECT OUT to any other peer's <ip>:<port> from its
 *   interactive CLI.  This means two peers can run on the SAME machine
 *   (e.g. two WSL2 terminals both on 127.0.0.1) as long as they use
 *   different ports – exactly the setup needed for local testing.
 */
#ifndef CONFIG_H
#define CONFIG_H

#define CONFIG_FILE  "emes.conf"
#define MAX_LINE_LEN 256

/* ---- Transport protocol ---- */
typedef enum {
    PROTO_TCP = 0,
    PROTO_UDP = 1
} Protocol;

/* ---- Cryptographic algorithm ---- */
typedef enum {
    CRYPTO_AES = 0,   /* Symmetric  – same key on both ends   */
    CRYPTO_RSA = 1    /* Asymmetric – public/private key pair  */
} CryptoType;

/* ---- Flat config struct ---- */
typedef struct {
    Protocol   protocol;
    CryptoType crypto;
    int        port;       /* port THIS peer listens on for inbound connections */
} EamesConfig;

int         config_load(EamesConfig *cfg, const char *path);
void        config_print(const EamesConfig *cfg);
const char *protocol_str(Protocol p);
const char *crypto_str(CryptoType c);

#endif /* CONFIG_H */
