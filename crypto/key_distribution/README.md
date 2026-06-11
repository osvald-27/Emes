# crypto/key_distribution/  –  Key Distribution (TODO)

## The Problem
AES needs BOTH sides to share the same secret key.
But how do you share a secret key over a network that an attacker is watching?
Sending it in plaintext is obviously useless.
This is the **Key Distribution Problem** – one of the oldest in cryptography.

## What Goes Here

### Diffie-Hellman Key Exchange (see also `../diffie_hellman/`)
Alice and Bob agree on a shared secret **without ever sending it**:

```
Public params: prime p, generator g

Alice:  picks private a   →  sends  A = g^a mod p
Bob:    picks private b   →  sends  B = g^b mod p

Shared secret = B^a mod p  (Alice computes)
              = A^b mod p  (Bob computes)
              = g^(ab) mod p   ← same result!
```
An eavesdropper sees A, B, g, p – but computing `a` from `g^a mod p`
is the **Discrete Logarithm Problem** (computationally hard).

### RSA Key Transport
Server generates an RSA key pair, publishes its public key.
Client encrypts the AES session key with the server's public key.
Only the server (holding the private key) can decrypt it.
After that, AES takes over for bulk data.

### X3DH (Extended Triple Diffie-Hellman)
Used in Signal / WhatsApp.  Provides **forward secrecy** – if your
long-term private key is ever stolen, past messages stay safe because
they were encrypted with temporary keys that no longer exist.

### KDC (Key Distribution Center)
Used in Kerberos (Active Directory, enterprise auth).
A trusted third party issues session tickets; no direct key exchange needed.

## Files to Create
- `dh_exchange.h / .c`     – basic Diffie-Hellman
- `rsa_key_transport.h / .c` – RSA-wrapped AES key delivery
- `session_manager.h / .c`   – manages per-connection session keys
