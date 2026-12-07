/*
 * cons/constraints.c  –  connection rules enforcement
 *
 * Networking analogy: think of this module as the firewall/ACL layer that
 * sits between the raw socket and the actual message handler.
 * Every connection has to clear customs here first.
 */
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <ifaddrs.h>          /* getifaddrs – enumerate local interfaces */
#include <netinet/in.h>
#include "constraints.h"

/* Global connection table */
ConnEntry g_connections[MAX_CONNECTIONS];
int       g_conn_count = 0;

/* ================================================================
 *  con_is_local_ip
 *
 *  Uses getifaddrs() to walk every network interface on this machine
 *  (eth0, wlan0, lo, docker0, eth0 inside WSL2, …) and compare each
 *  one's IPv4 address against the candidate.
 *
 *  Why: on a LAN, 192.168.1.5 might be "this machine" even though it's
 *  not the loopback address.  String comparison against "127.0.0.1"
 *  alone would miss that case.
 * ================================================================ */
int con_is_local_ip(const char *ip) {
    /* Loopback always counts as "local" */
    if (strcmp(ip, "127.0.0.1") == 0 ||
        strcmp(ip, "::1")       == 0 ||
        strcmp(ip, "localhost") == 0) return 1;

    struct ifaddrs *ifap = NULL, *ifa;
    if (getifaddrs(&ifap) != 0) return 0;   /* can't enumerate -> assume not local */

    int found = 0;
    for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;

        char addr[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET,
                  &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr,
                  addr, sizeof(addr));

        if (strcmp(addr, ip) == 0) { found = 1; break; }
    }
    freeifaddrs(ifap);
    return found;
}

/* ================================================================
 *  con_is_self
 *
 *  A peer is "itself" only if BOTH the IP refers to this machine AND
 *  the port is the exact port this peer is currently listening on.
 *
 *  This is the key change from the old client/server design: same-IP
 *  is no longer enough to reject a connection, because two peers
 *  running on the SAME machine (127.0.0.1) but different ports are a
 *  perfectly valid pair to test against each other.
 * ================================================================ */
int con_is_self(const char *ip, int port, int own_port) {
    return port == own_port && con_is_local_ip(ip);
}

/* ================================================================
 *  con_protocol_match
 *
 *  The connecting peer announces which protocol it was configured for
 *  in the handshake.  If it doesn't match ours, we drop immediately –
 *  there's no point trying to exchange data using incompatible framing.
 * ================================================================ */
int con_protocol_match(Protocol peer_proto, Protocol our_proto) {
    return peer_proto == our_proto;
}

/* ================================================================
 *  Connection table
 *
 *  Simple fixed-size array.  In production you'd use a hash table
 *  keyed by fd, but a flat scan is perfectly readable for 32 entries.
 * ================================================================ */
int con_add_connection(const char *ip, int port, int fd) {
    for (int i = 0; i < MAX_CONNECTIONS; i++) {
        if (!g_connections[i].active) {
            strncpy(g_connections[i].ip, ip, sizeof(g_connections[i].ip) - 1);
            g_connections[i].ip[sizeof(g_connections[i].ip) - 1] = '\0';
            g_connections[i].port   = port;
            g_connections[i].fd     = fd;
            g_connections[i].active = 1;
            g_conn_count++;
            return i;
        }
    }
    return -1; /* table full */
}

void con_remove_connection(int fd) {
    for (int i = 0; i < MAX_CONNECTIONS; i++) {
        if (g_connections[i].active && g_connections[i].fd == fd) {
            g_connections[i].active = 0;
            g_conn_count--;
            return;
        }
    }
}

int con_count_active(void) { return g_conn_count; }

void con_list_connections(void) {
    if (g_conn_count == 0) { printf("[con] No active connections.\n"); return; }
    printf("[con] Active connections (%d / %d):\n", g_conn_count, MAX_CONNECTIONS);
    for (int i = 0; i < MAX_CONNECTIONS; i++) {
        if (g_connections[i].active)
            printf("  [%2d]  fd=%-3d  %s:%d\n",
                   i, g_connections[i].fd,
                   g_connections[i].ip,
                   g_connections[i].port);
    }
}
