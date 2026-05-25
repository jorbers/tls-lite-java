# TLSlite

A simplified TLS-like protocol implementation in Java demonstrating mutual authentication, ephemeral Diffie-Hellman key exchange, HKDF-based key derivation, and authenticated encryption over TCP sockets.

> **⚠️ Educational Use Only.** This implementation is not RFC-compliant and omits protections required for production use (see [Known Limitations](#known-limitations)).

---

## Architecture

```
src/
├── Client.java              Client-side handshake + encrypted messaging
├── Server.java              Server-side handshake + encrypted messaging
└── utils/
    ├── AESUtils.java        AES-128-CBC encrypt/decrypt
    ├── DHUtils.java         DH key generation (RFC 3526 Group 14, 2048-bit)
    ├── HMACUtils.java       HKDF-Extract/Expand, HMAC-SHA256, encrypted messaging
    ├── HandshakeUtils.java  Transcript management, serialized object send/receive
    ├── KeyAndCertUtils.java X.509 certificate loading, RSA key loading, sign/verify
    ├── SecretKeys.java      Data class for 6 session keys
    └── DebugUtils.java      Comparison and logging helpers

certs/                       CA certificate, signed client/server certs, RSA keys
keystores/                   JKS truststore and PKCS12 keystore
```

### Layer Breakdown

| Layer | Responsibility | Files |
|---|---|---|
| **Authentication** | X.509 certificate verification, RSA signing of DH public keys | `KeyAndCertUtils.java` |
| **Key Agreement** | Ephemeral Diffie-Hellman (RFC 3526 Group 14) | `DHUtils.java` |
| **Key Derivation** | HKDF-Extract (HMAC-SHA256) + chained HKDF-Expand → 6 session keys | `HMACUtils.java`, `SecretKeys.java` |
| **Record Protection** | AES-128-CBC with Encrypt-then-MAC (HMAC-SHA256) | `AESUtils.java`, `HMACUtils.java` |
| **Handshake Management** | Transcript tracking, serialized object I/O | `HandshakeUtils.java` |

![Architecture layers](docs/assets/architecture-layers.svg)

---

## Cryptographic Primitives

| Function | Primitive |
|---|---|
| Key Exchange | Diffie-Hellman Ephemeral, 2048-bit MODP (RFC 3526 Group 14) |
| Authentication | RSA-2048, SHA256withRSA signatures |
| Key Derivation | HKDF (HMAC-SHA256 extract + expand) |
| Symmetric Encryption | AES-128-CBC / PKCS5Padding |
| Message Authentication | HMAC-SHA256 |
| Certificate Format | X.509 PEM (CA-signed) |
| Private Key Format | PKCS#8 DER (RSA) |

---

## Build & Run

### Prerequisites

- Java 11+
- `make`
- Pre-generated certificates in `certs/` (included)

### Compile

```bash
make compile
```

### Run Server (Terminal 1)

```bash
make server
```

### Run Client (Terminal 2)

```bash
make client
```

![TLSlite running — server and client handshake](docs/assets/terminal-output.png)


The server listens on `localhost:5679`. The client connects, performs the handshake, and both sides exchange one encrypted message each.

### Clean

```bash
make clean
```

---

## Protocol Overview

The handshake follows a 12-step sequence modeled after TLS 1.2 DHE-RSA, simplified to a linear flow without cipher suite negotiation or session resumption.

![Handshake sequence](docs/assets/handshake-sequence.svg)

| Step | Direction | Data | Purpose |
|---|---|---|---|
| 1 | C → S | 32-byte nonce | Freshness guarantee, replay attack prevention |
| 2 | S → C | Server certificate | Server identity |
| 3 | S → C | Server DH public key | Key agreement material |
| 4 | S → C | RSA signature of DH public key | Authenticate DH key to prevent MITM |
| 5 | C → S | Client certificate | Client identity (mutual auth) |
| 6 | C → S | Client DH public key | Key agreement material |
| 7 | C → S | RSA signature of DH public key | Authenticate DH key to prevent MITM |
| 8 | Both | — | Verify RSA signatures on received DH keys |
| 9 | Both | — | Compute DH shared secret → HKDF-Extract (PRK) → HKDF-Expand (6 keys) |
| 10 | S → C | HMAC over transcript | Server proves transcript integrity |
| 11 | C → S | HMAC over transcript | Client proves transcript integrity |
| 12 | Both | AES-CBC(message ‖ HMAC) | Encrypted bidirectional messaging |

Full protocol specification: [PROTOCOL.md](PROTOCOL.md)

### Session Keys Derived

Six keys are derived via chained HKDF-Expand from the PRK:

1. `serverEncrypt` — AES key for server → client encryption
2. `clientEncrypt` — AES key for client → server encryption
3. `serverMAC` — HMAC key for server → client integrity
4. `clientMAC` — HMAC key for client → server integrity
5. `serverIV` — IV for server → client AES-CBC
6. `clientIV` — IV for client → server AES-CBC

---

## Known Limitations

### Security

- **Static IV reuse.** IVs are derived once via HKDF and reused for every message. AES-CBC requires a unique IV per encryption operation.
- **Timing-unsafe HMAC comparison.** Handshake HMAC verification uses `Arrays.equals()` instead of constant-time `MessageDigest.isEqual()`.
- **No DH public key validation.** Received DH public keys are not checked for `1 < pub < p-1`, enabling small-subgroup attacks.
- **Deserialization attack surface.** `ObjectInputStream.readObject()` is used without an `ObjectInputFilter`.
- **No certificate chain validation.** Certificate expiry, revocation (CRL/OCSP), and chain depth are not checked.

### Protocol

- Does not implement any TLS RFC in full (no record framing, no alert protocol, no cipher suite negotiation, no session resumption, no ALPN).
- No explicit state machine — handshake state is implicit in sequential code execution.
- Static transcript (`HandshakeUtils`) prevents concurrent session support.

### Operational

- Single-threaded, blocking I/O — one client per server instance.
- Hard-coded host (`localhost`), port (`5679`), and certificate file paths.
- No connection timeouts.
- No resource cleanup on exception paths (missing `try-with-resources`/`finally`).
- No unit or integration tests.

---

## Certificate Infrastructure

Certificates were generated using OpenSSL with the configuration in `certs/config.cnf`:

- **CA:** Self-signed root (`CACertificate.pem` / `CAprivateKey.pem`)
- **Server:** CA-signed (`CASignedServerCertificate.pem` / `serverPrivateKey.der`)
- **Client:** CA-signed (`CASignedClientCertificate.pem` / `clientPrivateKey.der`)
- RSA key size: 4096-bit (per `config.cnf` default_bits)
