# Security Considerations

> **⚠️ Educational Implementation Only.** Do not use this codebase in production environments.

TLSlite is a simplified, non-compliant TLS-like protocol implementation created strictly for academic and portfolio demonstration purposes.

## Cryptographic Concepts Demonstrated
- **Mutual Authentication:** Using CA-signed X.509 certificates and RSA signatures.
- **Ephemeral Key Exchange:** Perfect Forward Secrecy (PFS) via Diffie-Hellman Ephemeral (DHE) over RFC 3526 Group 14 (2048-bit).
- **Key Derivation (HKDF):** Utilizing HKDF-Extract and chained HKDF-Expand to derive separate session keys for encryption, MAC, and IVs.
- **Authenticated Encryption:** Implementing an Encrypt-then-MAC pattern using AES-128-CBC and HMAC-SHA256.
- **Transcript Integrity:** Exchanging HMACs computed over the handshake transcript to prevent tampering.

## Known Limitations and Vulnerabilities
This implementation is designed to be readable and self-contained, intentionally omitting complex state machines and full RFC 5246/8446 compliance. 

**Critical gaps for production include:**
1. **Static IV Reuse:** The IVs generated via HKDF are reused for all messages, breaking AES-CBC security properties. Production implementations must use unique IVs per operation.
2. **Timing Side-Channels:** Certain HMAC comparisons during the handshake use `Arrays.equals()` instead of a constant-time comparison like `MessageDigest.isEqual()`.
3. **No DH Public Key Validation:** Received DH public keys are not validated against the modulus (`1 < pub < p-1`), enabling potential small-subgroup attacks.
4. **Deserialization Surface:** The use of raw `ObjectInputStream` introduces Java deserialization risks without proper `ObjectInputFilter` guards.
5. **Missing PKI Checks:** Certificate chain depth, expiration, and CRL/OCSP revocation checks are not performed.
6. **No State Machine:** Handshake state is implicitly managed via blocking I/O, lacking robustness against out-of-order messages.
