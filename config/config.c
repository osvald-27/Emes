/*
 * config/config.c  –  parse emes.conf
 *
 * Format:  KEY=VALUE  (lines starting with # are comments)
 *
 * Why a config file and not CLI flags only?
 *   The spec says config is resolved BEFORE the interactive console opens.
 *   A file makes it easy to ship the same binary to another machine and just
 *   edit one text file to match that machine's setup – no recompile needed.
 *
 *   The PORT value can still be overridden at the command line
 *   (./emes_peer <port>) – handy for running several peers on one
 *   machine (e.g. WSL2) without juggling multiple config files.
 */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "config.h"

/* ---------- helpers ---------- */
static char *trim(char *s) {
    while (*s == ' ' || *s == '\t') s++;
    char *e = s + strlen(s) - 1;
    while (e > s && (*e == ' ' || *e == '\t' || *e == '\r' || *e == '\n')) *e-- = '\0';
    return s;
}

/* ---------- public API ---------- */

int config_load(EamesConfig *cfg, const char *path) {
    /* Safe defaults – the system works even with no config file */
    cfg->protocol = PROTO_TCP;
    cfg->crypto   = CRYPTO_AES;
    cfg->port     = 6000;

    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "[config] '%s' not found – using defaults\n", path);
        return 0;
    }

    char line[MAX_LINE_LEN];
    while (fgets(line, sizeof(line), f)) {
        char *l = trim(line);
        if (*l == '#' || *l == '\0') continue;  /* skip comments / blanks */

        char key[64] = {0}, val[64] = {0};
        if (sscanf(l, "%63[^=]=%63s", key, val) != 2) continue;

        char *k = trim(key);
        char *v = trim(val);

        if      (strcmp(k, "PROTOCOL") == 0) cfg->protocol = strcmp(v, "UDP") == 0 ? PROTO_UDP : PROTO_TCP;
        else if (strcmp(k, "CRYPTO")   == 0) cfg->crypto   = strcmp(v, "RSA") == 0 ? CRYPTO_RSA : CRYPTO_AES;
        else if (strcmp(k, "PORT")     == 0) cfg->port     = atoi(v);
        /* Legacy keys from the old client/server split – still honoured so
         * an old emes.conf doesn't silently fall back to the default port. */
        else if (strcmp(k, "SERVER_PORT") == 0 && cfg->port == 6000) cfg->port = atoi(v);
    }
    fclose(f);
    return 1;
}

const char *protocol_str(Protocol p) { return p == PROTO_TCP ? "TCP" : "UDP"; }
const char *crypto_str(CryptoType c) { return c == CRYPTO_AES ? "AES-128-CBC" : "RSA"; }

void config_print(const EamesConfig *cfg) {
    printf("[config] Protocol : %s\n", protocol_str(cfg->protocol));
    printf("[config] Crypto   : %s\n", crypto_str(cfg->crypto));
    printf("[config] Port     : %d\n", cfg->port);
}
