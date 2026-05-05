# TLSlite Protocol Specification

This document describes the handshake and record-layer protocol implemented by TLSlite. The protocol is modeled after TLS 1.2 DHE-RSA but simplified to a fixed cipher suite with no negotiation phase.

---

## 1. Parameters

| Parameter | Value | Source |
|---|---|---|
| DH Group | RFC 3526 Group 14 (2048-bit MODP) | `DHUtils.java:L7-L14` |
| DH Generator | g = 2 | `DHUtils.java:L16` |
| RSA Key Size | 4096-bit (certificate keys) | `certs/config.cnf:L88` |
| Signature Algorithm | SHA256withRSA | `KeyAndCertUtils.java:L117` |
| KDF | HKDF (HMAC-SHA256 extract + expand) | `HMACUtils.java:L19-L61` |
| Symmetric Cipher | AES-128-CBC / PKCS5Padding | `AESUtils.java:L9` |
| MAC Algorithm | HMAC-SHA256 (32-byte output) | `HMACUtils.java:L72` |
| Nonce Length | 32 bytes | `HandshakeUtils.java:L26-L29` |
| Transport | TCP (Java `Socket` / `ServerSocket`) | `Client.java:L21`, `Server.java:L20` |
| Serialization | Java `ObjectOutputStream` / `ObjectInputStream` | `Client.java:L25-L26` |

---

## 2. Pre-Handshake Setup

Before the handshake begins, both parties must have:

### Server
1. A CA-signed X.509 certificate (`CASignedServerCertificate.pem`)
2. The corresponding RSA private key in PKCS#8 DER format (`serverPrivateKey.der`)

### Client
1. A CA-signed X.509 certificate (`CASignedClientCertificate.pem`)
2. The corresponding RSA private key in PKCS#8 DER format (`clientPrivateKey.der`)

### Both
- Access to the CA certificate for verification (the networked implementation trusts certificates implicitly after DH signature verification)

---

## 3. Handshake Protocol

### Connection Establishment

```
Client                                          Server
  |                                               |
  |  ---- TCP SYN/SYN-ACK/ACK (localhost:5679) -->|
  |                                               |
```

The server binds to port 5679 and blocks on `ServerSocket.accept()`. The client initiates a TCP connection.

---

### Phase 1: Nonce Exchange

```
Client                                          Server
  |                                               |
  |  ---- clientNonce (32 random bytes) --------->|
  |                                               |
```

**Client action** (`Client.java:L41-L42`):
1. Generate 32 cryptographically random bytes using `SecureRandom`.
2. Send via `ObjectOutputStream`.
3. Add to local transcript.

**Server action** (`Server.java:L46`):
1. Read object from `ObjectInputStream`.
2. Add to local transcript.

**Transcript state:** `[clientNonce]`

---

### Phase 2: Server Handshake

```
Client                                          Server
  |                                               |
  |  <---- serverCert --------------------------  |
  |  <---- serverDHPub -------------------------  |
  |  <---- signedServerDHPub -------------------  |
  |                                               |
```

**Server action** (`Server.java:L38-L50`):
1. Generate DH private key: random `BigInteger` in range `[1, p-1]`.
2. Compute DH public key: `g^privKey mod p`.
3. Sign DH public key with RSA private key: `SHA256withRSA(dhPub.toByteArray())`.
4. Send three objects in order: `Certificate`, `BigInteger`, `byte[]`.
5. Add each to local transcript.

**Client action** (`Client.java:L46-L49`):
1. Read three objects in order.
2. Add each to local transcript.
3. Store for later verification.

**Transcript state:** `[clientNonce, serverCert, serverDHPub, signedServerDHPub]`

---

### Phase 3: Client Handshake

```
Client                                          Server
  |                                               |
  |  ---- clientCert --------------------------->  |
  |  ---- clientDHPub -------------------------->  |
  |  ---- signedClientDHPub -------------------->  |
  |                                               |
```

**Client action** (`Client.java:L33-L56`):
1. Generate DH private key: random `BigInteger` in range `[1, p-1]`.
2. Compute DH public key: `g^privKey mod p`.
3. Sign DH public key with RSA private key.
4. Send three objects: `Certificate`, `BigInteger`, `byte[]`.
5. Add each to local transcript.

**Server action** (`Server.java:L57-L60`):
1. Read three objects.
2. Add each to local transcript.

**Transcript state:** `[clientNonce, serverCert, serverDHPub, signedServerDHPub, clientCert, clientDHPub, signedClientDHPub]`

---

### Phase 4: Signature Verification

Both parties verify the RSA signature on the received DH public key.

**Client verifies server** (`Client.java:L62-L64`):
```
SHA256withRSA.verify(serverDHPub.toByteArray(), signedServerDHPub, serverCert.getPublicKey())
```

**Server verifies client** (`Server.java:L66-L68`):
```
SHA256withRSA.verify(clientDHPub.toByteArray(), signedClientDHPub, clientCert.getPublicKey())
```

If verification fails, a `SecurityException` is thrown and the connection is terminated.

---

### Phase 5: Shared Secret Computation

Both parties compute the DH shared secret independently:

**Client** (`Client.java:L67`):
```
sharedSecret = serverDHPub ^ clientDHPriv mod p
```

**Server** (`Server.java:L71`):
```
sharedSecret = clientDHPub ^ serverDHPriv mod p
```

Both values are equal by the DH property: `g^(a*b) mod p`.

---

### Phase 6: Key Derivation

Key derivation uses HKDF in two stages (`HMACUtils.java:L19-L61`):

#### 6a. Extract (PRK Generation)

```
PRK = HMAC-SHA256(key=clientNonce, data=sharedSecret.toByteArray())
```

The client nonce serves as the HKDF salt. The shared secret serves as the input keying material.

#### 6b. Expand (Session Key Derivation)

Six keys are derived in a chain where each key's output feeds the next key's input:

```
serverEncrypt = HKDF-Expand(PRK,           "server encrypt" || 0x01)[0:16]
clientEncrypt = HKDF-Expand(serverEncrypt,  "client encrypt" || 0x01)[0:16]
serverMAC     = HKDF-Expand(clientEncrypt,  "server MAC"     || 0x01)[0:16]
clientMAC     = HKDF-Expand(serverMAC,      "client MAC"     || 0x01)[0:16]
serverIV      = HKDF-Expand(clientMAC,      "server IV"      || 0x01)[0:16]
clientIV      = HKDF-Expand(serverIV,       "client IV"      || 0x01)[0:16]
```

Where `HKDF-Expand(key, info)` is:
```
HMAC-SHA256(key=key, data=info)[0:16]
```

Each output is truncated to 16 bytes (128 bits) for AES-128 compatibility.

#### Key Assignments

| Key | Type | Algorithm | Purpose |
|---|---|---|---|
| `serverEncrypt` | `SecretKeySpec("AES")` | AES-128 | Encrypt server → client messages |
| `clientEncrypt` | `SecretKeySpec("AES")` | AES-128 | Encrypt client → server messages |
| `serverMAC` | `SecretKeySpec("HmacSHA256")` | HMAC-SHA256 | MAC server → client messages |
| `clientMAC` | `SecretKeySpec("HmacSHA256")` | HMAC-SHA256 | MAC client → server messages |
| `serverIV` | `IvParameterSpec` | — | AES-CBC IV for server → client |
| `clientIV` | `IvParameterSpec` | — | AES-CBC IV for client → server |

---

### Phase 7: Handshake Integrity Verification (Finished Messages)

#### 7a. Server Sends HMAC First

**Server** (`Server.java:L85-L87`):
1. Serialize transcript to bytes via `ObjectOutputStream` → `ByteArrayOutputStream`.
2. Compute `serverHMAC = HMAC-SHA256(key=serverMAC, data=transcriptBytes)`.
3. Send `serverHMAC` and add to transcript.

```
Client                                          Server
  |                                               |
  |  <---- serverHMAC --------------------------  |
  |                                               |
```

#### 7b. Client Verifies and Responds

**Client** (`Client.java:L80-L93`):
1. Serialize transcript to bytes (transcript does **not** include `serverHMAC` at this point).
2. Read `receivedServerHMAC` from stream (do **not** add to transcript yet).
3. Compute `expectedServerHMAC = HMAC-SHA256(key=serverMAC, data=transcriptBytes)`.
4. Compare `expectedServerHMAC` against `receivedServerHMAC`.
5. If match: add `receivedServerHMAC` to transcript.
6. Compute `clientHMAC = HMAC-SHA256(key=clientMAC, data=transcriptBytes)`.
7. Send `clientHMAC` and add to transcript.

```
Client                                          Server
  |                                               |
  |  ---- clientHMAC --------------------------->  |
  |                                               |
```

> **Note:** Both `serverHMAC` and `clientHMAC` are computed over the same transcript snapshot (before either HMAC is added). The client HMAC does not cover the server HMAC.

#### 7c. Server Verifies Client HMAC

**Server** (`Server.java:L90-L99`):
1. Read `receivedClientHMAC`.
2. Compute `expectedClientHMAC = HMAC-SHA256(key=clientMAC, data=transcriptBytes)`.
3. Compare and verify.
4. Add to transcript.

**Final transcript state:** `[clientNonce, serverCert, serverDHPub, signedServerDHPub, clientCert, clientDHPub, signedClientDHPub, serverHMAC, clientHMAC]`

---

## 4. Record Layer (Encrypted Messaging)

After the handshake completes, both parties exchange encrypted messages using the derived session keys.

### Message Format

```
┌─────────────────────────────────────────────────┐
│                Encrypted Payload                │
│  ┌───────────────────┬────────────────────────┐ │
│  │  plaintext (N bytes) │  HMAC-SHA256 (32 bytes) │ │
│  └───────────────────┴────────────────────────┘ │
│         AES-128-CBC / PKCS5Padding              │
└─────────────────────────────────────────────────┘
```

### Send Path (`HMACUtils.sendEncryptedMessage`, `HMACUtils.java:L78-L89`)

1. Convert plaintext `String` to `byte[]`.
2. Compute `msgHMAC = HMAC-SHA256(key=senderMAC, data=plaintextBytes)`.
3. Concatenate: `payload = plaintextBytes || msgHMAC`.
4. Encrypt: `ciphertext = AES-CBC-Encrypt(key=senderEncrypt, iv=senderIV, data=payload)`.
5. Send `ciphertext` as serialized `byte[]`.

### Receive Path (`HMACUtils.receiveAndDecryptMessage`, `HMACUtils.java:L103-L129`)

1. Read `ciphertext` from stream.
2. Decrypt: `payload = AES-CBC-Decrypt(key=senderEncrypt, iv=senderIV, data=ciphertext)`.
3. Split `payload` into `msgBytes` (first N-32 bytes) and `receivedHMAC` (last 32 bytes).
4. Compute `expectedHMAC = HMAC-SHA256(key=senderMAC, data=msgBytes)`.
5. Compare using `MessageDigest.isEqual(expectedHMAC, receivedHMAC)` (constant-time).
6. If match: return `new String(msgBytes)`.
7. If mismatch: throw `SecurityException("HMAC verification failed. Message integrity compromised.")`.

### Protection Properties

| Property | Mechanism |
|---|---|
| Confidentiality | AES-128-CBC encryption |
| Integrity | HMAC-SHA256 over plaintext, verified after decryption |
| Authentication | HMAC keys are direction-specific (derived separately for client/server) |
| Construction | Encrypt-then-MAC: HMAC is computed over plaintext, then both are encrypted together |

> **Note on Encrypt-then-MAC terminology:** The implementation computes HMAC over plaintext and encrypts `plaintext || HMAC` together. This is technically MAC-then-Encrypt (the MAC is computed before encryption). True Encrypt-then-MAC would compute the MAC over the ciphertext. The current construction is still secure against message tampering because an attacker cannot modify the ciphertext without detection (the HMAC will not match after decryption), but it does not prevent padding oracle attacks inherent to CBC mode.

---

## 5. Transcript Rules

The handshake transcript is a shared data structure used to ensure both parties processed the same sequence of messages.

### Implementation

- Stored as a `static List<Object>` in `HandshakeUtils.java:L14`.
- Each sent or received handshake object is appended in order.
- Serialized to bytes via `ObjectOutputStream` → `ByteArrayOutputStream` for HMAC computation.

### Ordering

| Index | Object | Added By |
|---|---|---|
| 0 | `clientNonce` (byte[]) | Client: send, Server: receive |
| 1 | `serverCert` (Certificate) | Server: send, Client: receive |
| 2 | `serverDHPub` (BigInteger) | Server: send, Client: receive |
| 3 | `signedServerDHPub` (byte[]) | Server: send, Client: receive |
| 4 | `clientCert` (Certificate) | Client: send, Server: receive |
| 5 | `clientDHPub` (BigInteger) | Client: send, Server: receive |
| 6 | `signedClientDHPub` (byte[]) | Client: send, Server: receive |
| 7 | `serverHMAC` (byte[]) | Server: send, Client: receive (added after verification) |
| 8 | `clientHMAC` (byte[]) | Client: send, Server: receive (added after verification) |

### HMAC Computation Snapshot

- Both `serverHMAC` and `clientHMAC` are computed over transcript indices `[0–6]`.
- Neither HMAC covers the other (both use the same transcript snapshot taken before either HMAC is added).

---

## 6. Sequence Diagram

```
Client                                              Server
  │                                                    │
  │──── TCP Connect (localhost:5679) ─────────────────>│
  │                                                    │
  │  PHASE 1: Nonce                                    │
  │──── clientNonce [32 bytes] ───────────────────────>│
  │                                                    │
  │  PHASE 2: Server Handshake                         │
  │<──── serverCert ──────────────────────────────────-│
  │<──── serverDHPub ─────────────────────────────────-│
  │<──── signedServerDHPub ───────────────────────────-│
  │                                                    │
  │  PHASE 3: Client Handshake                         │
  │──── clientCert ───────────────────────────────────>│
  │──── clientDHPub ──────────────────────────────────>│
  │──── signedClientDHPub ────────────────────────────>│
  │                                                    │
  │  PHASE 4: Signature Verification (local)           │
  │  verify(serverDHPub, sig, serverCert.pubKey)       │
  │                    verify(clientDHPub, sig, clientCert.pubKey)
  │                                                    │
  │  PHASE 5: Shared Secret (local)                    │
  │  ss = serverDHPub^clientPriv mod p                 │
  │                    ss = clientDHPub^serverPriv mod p│
  │                                                    │
  │  PHASE 6: Key Derivation (local)                   │
  │  PRK = HKDF-Extract(nonce, ss)                     │
  │  6 keys = HKDF-Expand(PRK, tags)                   │
  │                                                    │
  │  PHASE 7: Finished Messages                        │
  │<──── serverHMAC(transcript[0:6], serverMAC) ──────-│
  │  [verify, then add to transcript]                  │
  │──── clientHMAC(transcript[0:6], clientMAC) ───────>│
  │                    [verify, then add to transcript] │
  │                                                    │
  │  ═══════════ HANDSHAKE COMPLETE ═══════════════    │
  │                                                    │
  │  RECORD LAYER: Encrypted Messaging                 │
  │──── AES-CBC(msg ‖ HMAC, clientEncrypt, clientIV) ─>│
  │<──── AES-CBC(msg ‖ HMAC, serverEncrypt, serverIV) ─│
  │                                                    │
  │──── TCP Close ────────────────────────────────────>│
```
