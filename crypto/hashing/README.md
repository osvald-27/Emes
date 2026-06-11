# crypto/hashing/  –  Cryptographic Hash Functions (TODO)

## What Is a Hash Function?
A function H(m) that:
  1. Accepts input of **any length**
  2. Produces output of **fixed length** (e.g. 256 bits)
  3. Is **one-way** – you cannot reverse it
  4. Is **collision-resistant** – two different inputs should not produce the same output

## What Goes Here

### SHA-256 (Priority)
The workhorse of modern cryptography.
Used in: Bitcoin, TLS, Git, HMAC, JWT, password hashing (with bcrypt/PBKDF2 on top).
Output: 32 bytes (256 bits).

### SHA-1 (Historical / Educational)
Broken for collision resistance (since 2017 – SHAttered attack).
Still appears in legacy systems. Good to implement to understand *why* it broke.

### MD5 (Historical / Educational)
128-bit output. Broken. Fast to implement. Shows the evolution of hash design.

## Hashing in the Context of Emes
Once `authentication/` is implemented, every message sent over the wire
will carry a `HMAC-SHA256(session_key, ciphertext)` tag.
The receiver checks the tag BEFORE decrypting – this is the
**Encrypt-then-MAC** (EtM) construction used in TLS 1.3.

## Files to Create
- `sha256.h / .c`   – SHA-256 from scratch
- `sha1.h / .c`     – SHA-1 (educational)
- `md5.h / .c`      – MD5 (educational, broken – note clearly)
- `hash_utils.h`    – common hex-encoding helpers
