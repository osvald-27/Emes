# crypto/diffie_hellman/  –  Diffie-Hellman Key Exchange (TODO)

## The Magic of Diffie-Hellman
Two parties agree on a shared secret over a **completely public channel**
without ever sending the secret.  Published by Whitfield Diffie and Martin
Hellman in 1976 – one of the most important ideas in all of computer science.

## The Colour Analogy (before the math)
```
  1. Alice and Bob agree on a PUBLIC colour: yellow
  2. Alice picks a SECRET colour: red    → mixes → orange  → sends orange to Bob
  3. Bob   picks a SECRET colour: blue   → mixes → green   → sends green to Alice
  4. Alice mixes her red    with Bob's green  → brown (olive)
  5. Bob   mixes his  blue  with Alice's orange → brown (olive)
  6. Eve intercepted orange and green but cannot un-mix them.
```

## The Math
```c
// Public parameters (agreed in advance, sent in plaintext)
uint64_t p = 23;   // a large prime
uint64_t g = 5;    // a primitive root of p

// Alice
uint64_t a = 6;                  // Alice's private key (secret)
uint64_t A = mod_pow(g, a, p);   // A = 5^6 mod 23 = 8  (sent to Bob)

// Bob
uint64_t b = 15;                 // Bob's private key (secret)
uint64_t B = mod_pow(g, b, p);   // B = 5^15 mod 23 = 19  (sent to Alice)

// Shared secret
uint64_t s_alice = mod_pow(B, a, p);  // 19^6  mod 23 = 2
uint64_t s_bob   = mod_pow(A, b, p);  // 8^15  mod 23 = 2  ← same!
```
Eve sees g, p, A=8, B=19 – recovering `a` or `b` requires solving
the Discrete Logarithm Problem (hard for large p).

## ECDH (Elliptic Curve Diffie-Hellman)
Same idea but using points on an elliptic curve instead of integers.
Much smaller keys for the same security: 256-bit ECDH ≈ 3072-bit DH.
Used in TLS 1.3, Signal, WireGuard.

## Files to Create
- `dh.h / .c`         – classic DH with 64-bit or big-integer p
- `ecdh_stub.h`       – placeholder for ECDH (complex, but important to name)
- `dh_handshake.h/.c` – integrate DH into the Emes connection setup
