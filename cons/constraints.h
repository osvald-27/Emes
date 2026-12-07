/*
 * cons/constraints.h  –  Emes connection constraints
 *
 * This module is the gatekeeper.  Every connection (inbound or
 * outbound) passes through here before it joins the connection table.
 *
 * Rules enforced:
 *   1. Maximum simultaneous connections (MAX_CONNECTIONS).
 *   2. A peer cannot connect to ITSELF – i.e. the exact <ip>:<port> it
 *      is currently listening on.  This is checked by IP *and* port,
 *      not IP alone, so two peers on the SAME machine (same IP,
 *      different ports) are perfectly free to connect to each other.
 *      That's what makes single-host (e.g. WSL2) testing possible.
 *   3. Protocol handshake mismatch → hard drop.
 */
#ifndef CONSTRAINTS_H
#define CONSTRAINTS_H

#include "../config/config.h"

#define MAX_CONNECTIONS 32

/* ---- Active connection record ---- */
typedef struct {
    char ip[64];
    int  port;
    int  fd;
    int  active;   /* 1 = slot in use */
} ConnEntry;

extern ConnEntry g_connections[MAX_CONNECTIONS];
extern int       g_conn_count;

/* Returns 1 if 'ip' belongs to one of our own network interfaces
 * (including loopback / 127.0.0.1 / ::1 / "localhost"). */
int con_is_local_ip(const char *ip);

/* Returns 1 if connecting to <ip>:<port> would mean connecting to
 * THIS peer's own listening socket (same machine AND same port). */
int con_is_self(const char *ip, int port, int own_port);

/* Returns 1 if the two protocol values match */
int con_protocol_match(Protocol client_proto, Protocol server_proto);

/* Connection table management */
int  con_add_connection(const char *ip, int port, int fd);
void con_remove_connection(int fd);
int  con_count_active(void);
void con_list_connections(void);

#endif /* CONSTRAINTS_H */
