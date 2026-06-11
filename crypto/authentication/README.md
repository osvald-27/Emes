# crypto/authentication/  –  Authentication (TODO)

## The Problem
Encryption hides the message content, but it doesn't prove **who sent it**.
Authentication answers: "Did this message really come from who I think it did,
and was it tampered with in transit?"

## What Goes Here

### HMAC (Hash-based Message Authentication Code)
Attach a tag to every message: `tag = HMAC-SHA256(key, message)`.
The receiver recomputes the tag; if it doesn't match, the message was altered.
Unlike a plain hash, HMAC requires knowledge of the key to forge.

### Digital Signatures (RSA)
- **Sign**:   sig = hash(message)^d  mod n    ← private key
- **Verify**: check if sig^e mod n == hash(message)  ← public key
Anyone can verify; only the key holder can sign.
Used in TLS certificates, code signing, email (DKIM).

### Challenge-Response Authentication
Server sends a random nonce.  Client signs it with its private key.
Server verifies.  Prevents replay attacks (each session is unique).

### Certificate-based Authentication (simplified X.509)
A trusted CA (Certificate Authority) signs a public key and an identity.
This binds "I am server at 192.168.1.5" to a specific key.
Prevents man-in-the-middle attacks on Diffie-Hellman.

## Files to Create
- `hmac.h / .c`            – HMAC construction over SHA-256
- `digital_sig.h / .c`     – RSA signature sign/verify
- `challenge_resp.h / .c`  – nonce-based challenge/response
