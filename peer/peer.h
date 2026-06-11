/*
 * peer/peer.h  –  Emes peer public interface
 *
 * Emes is now PEER-TO-PEER.  There is one binary, emes_peer, and every
 * running instance is equal: it LISTENS on its own port for inbound
 * connections AND can CONNECT OUT to any other peer's <ip>:<port> via
 * the interactive CLI.
 *
 * Usage:
 *   ./emes_peer [port]
 *     - if [port] is given, it overrides PORT from emes.conf
 *       for this run only (handy for running several peers on one
 *       machine, e.g. several WSL2 terminals all on 127.0.0.1).
 *
 * CLI commands:
 *   list                  – show all active connections
 *   send <id> <text>      – encrypt and send text over connection #id
 *   connect <ip> <port>   – open an outbound connection to another peer
 *   keys                  – print active crypto keys
 *   quit                  – shut down
 *
 * Wire format (unchanged):
 *   [ 4-byte network-order length ][ <length> bytes of ciphertext ]
 *
 * Handshake (first exchange after TCP connect, regardless of who
 * dialled whom):
 *   Initiator → Responder : 4-byte protocol magic (EMES_MAGIC_TCP / _UDP)
 *   Responder → Initiator : 1 byte  0x01 (OK) or 0xFF (reject)
 */
#ifndef PEER_H
#define PEER_H

/* Protocol handshake magic values exchanged at connection setup. */
#define EMES_MAGIC_TCP  0x54435000u   /* "TCP\0" in ASCII */
#define EMES_MAGIC_UDP  0x55445000u   /* "UDP\0" in ASCII */

#define EMES_ACK_OK     0x01u
#define EMES_ACK_REJECT 0xFFu

#define RECV_BUF 8192

#endif /* PEER_H */
