# EnvShare Architecture & Security Specification

## 1. System Overview

**EnvShare** is a secure, local-first environment-variable access and sharing tool designed for individual developers, engineering teams, and AI coding agents.

### Core Philosophy & Principles
1. **Never Share Entire `.env` Files**: Secret distribution must be granular. Developers select specific variables on a need-to-know basis.
2. **Context & Ownership**: Every shared variable includes context, comments, and constraints describing why it is needed and how it should be used.
3. **Explicit Recipient Consent**: Both inbound shares and outbound variable requests require human-in-the-loop explicit approval before modifying local state.
4. **Zero-Knowledge Architecture**: The central relay server never sees or stores plaintext secret values or private encryption keys. Master secret stores remain local and encrypted.
5. **AI Safety & Human-in-the-Loop**: AI coding agents must never silently read or inject environment variables. Every AI secret request requires explicit developer authorization before being written to `.env`.
6. **Authenticated Developer Identities**: All sharing interactions require verified developer email accounts authenticated via email OTP and JWT session tokens, preventing identity spoofing and unauthorized key registration.
7. **No Homemade Cryptography**: All cryptographic primitives rely on standard, well-audited algorithms (ECDH P-256, HKDF-SHA256, AES-256-GCM, PBKDF2-SHA512, scrypt).

---

## 2. System Components

```mermaid
flowchart TB
    subgraph DevA["Developer A (Sender Local Workstation)"]
        A_UI["EnvShare UI (Variable Selector & Settings)"]
        A_Auth["Auth Service (JWT Session)"]
        A_Crypto["E2EE Cryptography Engine\n(ECDH / HKDF / AES-GCM)"]
        A_Vault[("Local Encrypted Vault")]
        A_Identity[("OS SecretStorage\n(Private Key A)")]
    end

    subgraph RelayServer["Zero-Knowledge Relay Server (FastAPI Relay)"]
        AuthAPI["Auth & Users API\n(/auth/request-otp, /auth/verify-otp, /users/search)"]
        RelayAPI["Transfer API\n(/transfers, /users/me/encryption-key)"]
        SMTPGateway["Google SMTP STARTTLS Service"]
        RedactFilter["Log Redaction Filter"]
        TransferDB[("Database: Verified Users, OTP Hashes,\nCiphertext Blobs (Zero Plaintext)")]
    end

    subgraph DevB["Developer B (Recipient Local Workstation)"]
        B_UI["EnvShare UI (Review & Conflict Resolver)"]
        B_Auth["Auth Service (JWT Session)"]
        B_Crypto["E2EE Cryptography Engine\n(ECDH / HKDF / AES-GCM)"]
        B_Vault[("Local Encrypted Vault")]
        B_Identity[("OS SecretStorage\n(Private Key B)")]
        B_Env[(".env File")]
    end

    subgraph AIAgentLayer["AI Coding Agent Ecosystem"]
        AIAgent["AI Coding Agent (Cline, Roo, Copilot)"]
    end

    %% Sender Flow
    A_UI --> A_Auth
    A_Auth -->|"Bearer JWT"| RelayAPI
    A_UI --> A_Crypto
    A_Vault --> A_UI
    A_Identity --> A_Crypto
    A_Crypto -->|"Ciphertext + Nonce + AuthTag + AAD (No Plaintext)"| RelayAPI

    %% Server Storage
    AuthAPI --> SMTPGateway
    AuthAPI --> TransferDB
    RelayAPI --> RedactFilter
    RelayAPI --> TransferDB

    %% Recipient Flow
    RelayAPI -->|"Download Ciphertext (Authenticated)"| B_Crypto
    B_Auth -->|"Bearer JWT"| RelayAPI
    B_Identity --> B_Crypto
    B_Crypto --> B_UI
    B_UI -->|"On Explicit Acceptance"| B_Vault
    B_UI -->|"Optional Sync"| B_Env

    %% AI Shield
    AIAgent -->|"AISecretRequest"| B_UI
```

---

## 3. Cryptographic Protocol & Identity Architecture (Phase 2 & 2.1)

### 3.1 Primitives & Standards
* **Authentication & OTP**: 6-digit cryptographically secure random codes are stored only as server-side SHA-256 hashes bound to the normalized email and JWT signing secret. Resend cooldown, IP/account limiting, and persistent failed-attempt lockout are enforced.
* **Session Authorization**: HS256 signed JSON Web Tokens (JWT) with standard expiration and sub claim.
* **Asymmetric Key Agreement**: ECDH over NIST Curve P-256 (`prime256v1`, SPKI public key encoding, PKCS#8 private key encoding).
* **Key Derivation Function (KDF)**: HKDF-SHA256 (RFC 5869) deriving a 256-bit symmetric Transfer Encryption Key (TEK) using info string `envshare-transfer-v1`.
* **Passphrase Fallback KDF**: New passphrase transfers use scrypt; legacy PBKDF2-SHA512 transfers remain decryptable.
* **Authenticated Encryption**: AES-256-GCM with a 128-bit random IV and 128-bit authentication tag.
* **Associated Authenticated Data (AAD)**: JSON-encoded canonical metadata `{"t": transferId, "s": senderId, "r": recipientId, "exp": expiresAt}`.

### 3.2 End-to-End Cryptographic & Authentication Flow

```
Developer A (Sender)                               Relay Server                              Developer B (Recipient)
--------------------                               ------------                              -----------------------
1. Request OTP (Email) ==========================> POST /auth/request-otp
                                                   Dispatches 6-digit OTP via SMTP ======> Receives OTP in Email
2. Enters OTP ===================================> POST /auth/verify-otp
                                                   Returns Bearer JWT Token
3. Generates ECDH P-256 Keypair locally
   (Private key stored in SecretStorage)
4. Registers Public Key =========================> PUT /users/me/encryption-key
                                                   (Bound to authenticated User ID)

                                                   [Recipient Onboarding]
                                                   POST /auth/verify-otp <================= Bob signs in via Email OTP
                                                   PUT /users/me/encryption-key <========== Bob registers ECDH PubKey B

5. Searches verified user =======================> GET /users/search?q=bob
                                                   Returns Bob's verified Public Key
6. Generates Ephemeral Keypair (ephPriv, ephPub)
7. SharedSecret = ECDH(ephPriv, BobPubKey)
8. TEK = HKDF-SHA256(SharedSecret, salt, "envshare-transfer-v1")
9. Encrypts payload with AES-256-GCM + AAD
10. Uploads Ciphertext with Bearer JWT ==========> POST /transfers (Status: pending)
                                                   (Server enforces sender_id == Alice)

                                                   GET /transfers/inbound/{bob} <========== 11. Bob lists inbound transfers
                                                   GET /transfers/{id} <=================== 12. Downloads Ciphertext
                                                                                            13. SharedSecret = ECDH(BobPrivKey, ephPub)
                                                                                            14. TEK = HKDF-SHA256(SharedSecret, salt)
                                                                                            15. Decrypts AES-256-GCM + verifies AAD
                                                                                            16. Reviews variables & resolves conflicts
                                                   POST /transfers/{id}/accept <=========== 17. Explicit Acceptance
                                                   (Status: accepted, consumed)
```

---

## 4. Server Data Visibility Matrix

| Field | Server Visible? | Description |
|---|:---:|---|
| **Plaintext Variable Values** | ❌ **NO** | Never sent to or stored on server. Exists only in workstation memory. |
| **Private Encryption Keys** | ❌ **NO** | Kept in local OS keychain (`SecretStorage`). Never leaves workstation. |
| **Plaintext Passwords** | ❌ **NO** | Zero passwords stored. Authentication uses short-lived HMAC-hashed OTPs. |
| **Variable Comments (inside payload)** | ❌ **NO** | Encrypted inside AES-GCM payload. |
| **Transfer Encryption Key (TEK)** | ❌ **NO** | Derived independently on endpoints via ECDH + HKDF. |
| **Verified User Email & Name** | ✅ YES | Stored in `users` table for recipient directory and routing. |
| **Public Encryption Key & Fingerprint** | ✅ YES | Published by authenticated user for ECDH key exchange. |
| **Transfer ID (UUID)** | ✅ YES | Used as lookup identifier in REST API. |
| **Sender & Recipient Identifier** | ✅ YES | Authenticated User IDs for transfer listing and authorization. |
| **Ciphertext, IV, Auth Tag, Salt** | ✅ YES | Encrypted binary blobs stored in relational database. |
| **Ephemeral Public Key (SPKI)** | ✅ YES | Sender's one-time public key needed by recipient for ECDH. |
| **Non-secret Variable Names Header** | ✅ YES | List of key names (e.g. `['PORT', 'DATABASE_URL']`) for UI preview before decryption. |
| **Expiration & Resolution Timestamps** | ✅ YES | Used for auto-expiration and status lifecycle enforcement. |

---

## 5. Threat Model & Trust Boundaries

```
+-------------------------------------------------------------------------------+
| Trust Boundary 1: Developer Workstation (Local Device)                        |
|                                                                               |
|  - Extension UI & In-memory plaintext buffers                                 |
|  - Local Encrypted Vault (AES-256-GCM)                                        |
|  - Platform Secure Enclave / OS SecretStorage (Private Identity Keys & JWT)   |
+-------------------------------------------------------------------------------+
                                      │
                                      │ E2EE Ciphertext + AuthTag + Nonce (No Plaintext)
                                      ▼
+-------------------------------------------------------------------------------+
| Trust Boundary 2: Online Relay Server & Network Transit (Untrusted)           |
|                                                                               |
|  - Blind courier: unable to derive TEK or decrypt secret payloads             |
|  - Enforces authenticated sender identity (prevents impersonation)            |
|  - Enforces one-time consumption, expiration, and sender revocation           |
|  - Aggressive log redaction filters against headers and token patterns        |
+-------------------------------------------------------------------------------+
                                      ▲
                                      │ Explicit User Approval Required
+-------------------------------------------------------------------------------+
| Trust Boundary 3: AI Coding Agent Ecosystem (Sandboxed)                       |
|                                                                               |
|  - AI emits `AISecretRequest` prompts                                         |
|  - AI CANNOT silently read, extract, or dump local vault credentials          |
+-------------------------------------------------------------------------------+
```

### Threat Scenarios & Mitigations

1. **User Identity Impersonation / Spoofing**:
   * *Threat*: An attacker registers a public key under another developer's email or creates transfers claiming to be someone else.
   * *Mitigation*: Public key registration requires an authenticated session (`PUT /users/me/encryption-key`). Sender ID on transfers is locked to `current_user.user_id`, preventing sender spoofing.
2. **Compromised Relay Server**:
   * *Threat*: An attacker gains full database access or root privileges on the FastAPI server.
   * *Mitigation*: The server holds only ciphertext, OTP hashes, and public keys. Without recipient private keys, the attacker cannot derive shared secrets or decrypt any environment variables.
3. **Man-in-the-Middle (MITM) Metadata Tampering**:
   * *Threat*: An adversary alters transfer ID, recipient ID, or extends the expiration timestamp in transit.
   * *Mitigation*: The AAD binds `transferId`, `senderId`, `recipientId`, and `expiresAt` directly to the AES-256-GCM authentication tag. Any tampering causes immediate cryptographic verification rejection.
4. **OTP Brute-Force & Flooding**:
   * *Threat*: An attacker attempts to guess 6-digit OTP codes or flood users with email requests.
   * *Mitigation*: 60-second cooldown per email, 5-minute code expiration, and lockout after 5 incorrect attempts with HMAC-SHA256 constant-time verification.
5. **Silent AI Secret Exfiltration**:
   * *Threat*: A rogue or compromised AI extension attempts to read all local `.env` keys.
   * *Mitigation*: The AI bridge only supports explicit developer modal dialogs. Unprompted vault reads are blocked.

---

## 6. Key Lifecycle & Destruction

1. **Session Authentication**: JWT access tokens are stored in VS Code `SecretStorage` and cleared upon explicit logout.
2. **Identity Keys**: Generated locally on client startup, stored in OS platform keychains (`SecretStorage`). Public key is published to the relay. On logout, cryptographic keys and local vaults are preserved so existing encrypted files remain accessible.
3. **Transfer Ephemeral Keys**: Generated per-transfer by the sender. Ephemeral private key is used once to compute ECDH shared secret and immediately garbage-collected/zeroed in memory.
4. **Transfer Encryption Keys (TEK)**: Derived in volatile memory during encryption/decryption and never persisted to disk.
5. **Payload Expiration**: Server marks transfers as `expired` when `now > expires_at`. One-time consumable transfers become `consumed` atomically before ciphertext retrieval and cannot be replayed.
6. **Migration and Instance Limits**: Database migrations are versioned and preserve existing records. IP-based OTP rate limits are process-local and not a distributed guarantee across multiple replicas.
