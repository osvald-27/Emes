# Emes – Encrypted Messaging System

A C project that simulates how messages are encrypted before travelling
across a network.  Built for the Security and Cryptosystems course at FET UB.

```
Emes/
├── emes.conf              ← edit this BEFORE running anything
├── Makefile
├── config/                ← reads emes.conf; consulted by every other module
│   ├── config.h
│   └── config.c
├── con/                   ← connection constraints (self-connect, protocol, capacity)
│   ├── constraints.h
│   └── constraints.c
├── crypto/                ← THE CORE
│   ├── crypto.h / .c      ← unified AES/RSA dispatch
│   ├── aes/               ← AES-128-CBC  (fully implemented)
│   ├── rsa/               ← RSA           (fully implemented, educational key size)
│   ├── key_distribution/  ← TODO: DH, X3DH, KDC
│   ├── authentication/    ← TODO: HMAC, digital signatures
│   ├── hashing/           ← TODO: SHA-256, SHA-1, MD5
│   └── diffie_hellman/    ← TODO: DH key exchange
└── peer/
    ├── peer.h
    └── peer.c             ← the ONE binary - every node is a peer
```

---

## The peer model

There is no more "server" and "client" – Emes is now **peer-to-peer**.
Every running `emes_peer`:

- **listens** on its own port for inbound connections, and
- can **dial out** to any other peer's `<ip>:<port>` from its CLI.

Both directions use the exact same handshake, the same encrypted
length-prefixed wire format, and the same connection table. Whoever
dials first is the "initiator" of the handshake; the other side is the
"responder" – that's the only asymmetry, and it's per-connection, not
per-node.

---

## Quick Start – two machines on a LAN

### 1. Configure
Edit `emes.conf` on both machines. `PROTOCOL=` and `CRYPTO=` must match
on both sides. `PORT=` is the port that machine listens on.

### 2. Build
```bash
cd Emes
make
```
Requires: `gcc`, `make`, `pthreads` (standard on Linux/macOS/WSL2).

### 3. Run on Machine A (e.g. 192.168.1.10, PORT=6000)
```bash
cd peer
cp ../emes.conf .
./emes_peer
```

### 4. Run on Machine B (e.g. 192.168.1.20, PORT=6000)
```bash
cd peer
cp ../emes.conf .
./emes_peer
```

### 5. Connect them
On Machine B's CLI:
```
> connect 192.168.1.10 6000
```
You'll see the handshake succeed, hex ciphertext fly across the socket,
and decrypted plaintext printed on both ends. Either side can `send` at
any time once connected.

---

## Quick Start – single machine / WSL2 (two peers, one IP)

This is the easiest way to test everything without a second machine.
Open two terminals (e.g. two WSL2 shells):

```bash
# Build once
cd Emes && make
cd peer && cp ../emes.conf .
```

**Terminal 1** (peer A, listens on 6001):
```bash
./emes_peer 6001
```

**Terminal 2** (peer B, listens on 6002):
```bash
./emes_peer 6002
> connect 127.0.0.1 6001
```

Now both terminals show `[con] ACCEPTED` / `Handshake ... OK`. From
either prompt:
```
> list
> send 0 Hello from B!
```

The trailing number on `./emes_peer <port>` overrides `PORT=` from
`emes.conf` for that run only — no need to maintain separate config
files per terminal.

---

## CLI commands

| Command | Effect |
|---------|--------|
| `list` | Show all active connections with slot IDs |
| `send <id> <text>` | Encrypt and send text over connection `<id>` |
| `connect <ip> <port>` | Open an outbound connection to another peer |
| `keys` | Print the active encryption key(s) |
| `quit` | Shut down gracefully |

---

## What con/ enforces

| Rule | Where |
|------|-------|
| Self-connection rejection | `con_is_self(ip, port, own_port)` – blocks `connect <self_ip> <own_port>` only. Same IP + a *different* port (the WSL2 case above) is allowed. |
| Protocol mismatch | `con_protocol_match()` compares the connecting peer's handshake magic against our config |
| Max 32 connections | `con_add_connection()` returns -1 when the table is full |

`con_is_local_ip()` (used internally by `con_is_self`) still walks every
network interface via `getifaddrs()` plus loopback/`127.0.0.1`/`::1`, so
self-detection works correctly whether you're on a LAN or `localhost`.

---

## Wire Format

Every message on the socket uses a simple length-prefixed framing:

```
┌────────────────┬─────────────────────────────────┐
│  4 bytes       │  N bytes                        │
│  msg length    │  ciphertext                     │
│  (network BE)  │  (AES-CBC or RSA-per-byte)       │
└────────────────┴─────────────────────────────────┘
```

Followed by a protocol handshake at connection time (the side that
called `connect` is the initiator, regardless of which peer it is):

```
Initiator → Responder :  4-byte magic  (0x54435000="TCP" or 0x55445000="UDP")
Responder → Initiator :  1-byte ack    (0x01=OK, 0xFF=reject)
```

---

## Crypto Summary

### AES-128-CBC  (`CRYPTO=AES`)
- **Symmetric** – same 16-byte key encrypts and decrypts.
- **CBC mode** – each block XORed with previous ciphertext to prevent pattern leakage.
- **PKCS#7 padding** – pads to 16-byte boundary.
- Key is currently hard-coded (the FIPS-197 test vector).
  When `crypto/key_distribution/` is implemented, it will be negotiated via DH.

### RSA  (`CRYPTO=RSA`)
- **Asymmetric** – encrypted with public key, decrypted with private key.
- Key pair generated at startup using Miller-Rabin primality testing.
- Each byte is encrypted as a separate 64-bit value (demo scale only).
- Real RSA would use OAEP padding and 2048-bit keys.

---

## Next Steps (open folders)

1. **`crypto/diffie_hellman/`** – implement DH so the AES key is negotiated,
   not hard-coded.
2. **`crypto/hashing/`** – implement SHA-256 for integrity checking.
3. **`crypto/authentication/`** – attach an HMAC tag to every message.
4. **`crypto/key_distribution/`** – combine DH + auth into a full handshake
   that replaces the current trivial 4-byte protocol magic.

Each folder has a `README.md` explaining the concept and what to build.
