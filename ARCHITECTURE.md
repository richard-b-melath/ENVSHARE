# EnvShare Architecture & Security Specification

## 1. System Overview

**EnvShare** is a secure, local-first environment-variable access and sharing tool designed for individual developers, engineering teams, and AI coding agents.

### Core Philosophy & Principles
1. **Never Share Entire `.env` Files**: Secret distribution must be granular. Developers select specific variables on a need-to-know basis.
2. **Context & Ownership**: Every shared variable can include context, comments, and constraints describing why it is needed and how it should be used.
3. **Explicit Recipient Consent**: Both inbound shares and outbound variable requests require human-in-the-loop explicit approval before modifying local state.
4. **Zero-Knowledge Architecture**: The central organization backend never sees or stores plaintext secret values. Master secret stores remain local and encrypted.
5. **AI Safety & Human-in-the-Loop**: AI coding agents must never silently read or inject environment variables. Every AI secret request requires explicit developer authorization before being written to `.env`.
6. **No Homemade Cryptography**: All cryptographic primitives rely on standard, well-audited algorithms (AES-256-GCM, PBKDF2/scrypt, asymmetric ECDH/Ed25519 or RSA-OAEP for end-to-end key exchange).

---

## 2. System Components

```mermaid
flowchart TB
    subgraph DeveloperWorkstation["Developer Workstation (Local Device)"]
        subgraph VSCodeExtension["VS Code Extension"]
            UI["EnvShare UI (TreeViews & Webviews)"]
            Parser[".env Parser & Sanitizer"]
            VaultService["Vault Service"]
            AuditService["Local Audit Logger"]
            AIBridge["AI Access Layer / Hook"]
        end
        LocalVault[("Local Encrypted Vault\n(AES-GCM / OS Keytar)")]
        EnvFile[(".env Files")]
    end

    subgraph CloudInfrastructure["EnvShare Cloud / Organization Backend"]
        OrgService["Organization & IAM Service"]
        TransferService["Zero-Knowledge Transfer Relay"]
        AuditBackend["Manager Audit Log Service"]
        PayloadDB[("Encrypted Payloads & Metadata DB")]
    end

    subgraph AIAgentLayer["AI Coding Agent Ecosystem"]
        AIAgent["AI Coding Agent\n(e.g., Cline, Roo, Copilot)"]
    end

    %% Interactions
    UI --> Parser
    Parser --> EnvFile
    UI --> VaultService
    VaultService --> LocalVault
    AIBridge --> UI
    AIAgent --> AIBridge

    %% Sync & Transfer
    VaultService -.->|"Encrypted E2EE Payloads (No Plaintext)"| TransferService
    TransferService --> PayloadDB
    OrgService --> TransferService
    AuditService -.->|"Sanitized Metadata Events"| AuditBackend
```

### 2.1 VS Code Extension
- **Role**: Primary developer interface for discovering `.env` files, selecting variables, managing comments, interacting with the local vault, and reviewing inbound/outbound shares and AI requests.
- **Components**:
  - `EnvDiscoveryService`: Scans open workspace roots for `.env` variants (`.env`, `.env.local`, `.env.development`, etc.).
  - `EnvParser`: Parses comments, quoted strings, escapes, and variables into structured abstract representations without logging or leaking raw values.
  - `SecretVault`: Encapsulates local secret storage operations.
  - `AuditLogger`: Records local audit actions (without secret values).
  - `VariableSelectorWebview`: Interactive checkbox-based variable selector with comment editing and zero-plaintext preview.

### 2.2 Local Encrypted Vault
- **Role**: Secure, local-first store holding sensitive credentials, project variables, and local encryption keys.
- **Security Design**:
  - Backed by platform keychains (via VS Code `SecretStorage` / OS Keychain API) and local encrypted files using AES-256-GCM authenticated encryption.
  - Plaintext values exist only in volatile process memory during direct user operations and are zeroed/garbage-collected after use.
  - *Phase 1 Note*: Uses an extensible `SecretVault` interface with a local encryption engine scaffold. Full OS keychain hardware integration and asymmetric keypair generation are scheduled for Phase 2.

### 2.3 Online Transfer Service (Phase 2+)
- **Role**: Zero-knowledge relay for transferring encrypted payloads between developers or teams.
- **Security Design**:
  - The server only stores:
    - Encrypted payload blobs (encrypted with the recipient's public key or a shared ephemeral key derived via ECDH).
    - Ephemeral cryptographic initialization vectors (IV) and authentication tags.
    - Non-sensitive transfer metadata (sender ID, recipient ID, variable name hashes/identifiers, expiration timestamp).
  - The server has no mechanism to decrypt the payload.

### 2.4 Organization Service (Phase 3+)
- **Role**: Enterprise governance, RBAC (role-based access control), team groups, and compliance audit logs.
- **Security Design**:
  - Manages workspace memberships, environment definitions (e.g. `staging`, `production`), and sharing policies.
  - Receives only sanitized audit events (e.g., `user_alice shared key STRIPE_KEY with user_bob at 2026-09-17T16:00:00Z`).
  - Strict zero-knowledge guarantee: Server logs and DB never store plaintext secrets.

### 2.5 AI Access Layer
- **Role**: Controlled, explicit bridge between autonomous or semi-autonomous AI coding agents and project environment variables.
- **Workflow & Rules**:
  1. An AI agent requests a missing secret (e.g., `OPENAI_API_KEY` for a chatbot service).
  2. The extension captures the request (`AISecretRequest`) and surfaces a native VS Code notification/dialog.
  3. The prompt displays: Agent Name, Requested Variable Name, Reason/Context provided by the AI, and Target File (`.env`).
  4. The developer must explicitly choose **Approve & Inject**, **Select Alternative Value**, or **Deny**.
  5. Under no circumstances does an AI agent receive raw unprompted read access to the local vault or `.env` files through this layer.

---

## 3. Trust Boundaries & Security Model

```
+------------------------------------------------------------------------+
| Trust Boundary 1: Developer Local Machine                              |
|                                                                        |
|  [VS Code Extension UI]  <--->  [Memory Space (Plaintext temporary)]   |
|            |                                |                          |
|            v                                v                          |
|  [Local Encrypted Vault] <---> [OS Keychain / SecretStorage]           |
|                                                                        |
+------------------------------------------------------------------------+
                               |
                               | (Only Encrypted Payloads + Nonce/Tag)
                               v
+------------------------------------------------------------------------+
| Trust Boundary 2: EnvShare Cloud / Organization Backend (Untrusted)   |
|                                                                        |
|  - Encrypted Transfer Blob Store (Zero Knowledge)                      |
|  - Organization Membership & RBAC Rules                                |
|  - Audit Log Collector (Metadata only, NO secrets)                     |
+------------------------------------------------------------------------+
                               ^
                               | (Explicit Human Approval Required)
+------------------------------------------------------------------------+
| Trust Boundary 3: AI Coding Agent Ecosystem (Untrusted / Sandboxed)    |
|                                                                        |
|  - AI Agents can submit `AISecretRequest`                              |
|  - AI Agents CANNOT directly query Vault or read arbitrary secrets    |
+------------------------------------------------------------------------+
```

### Security Invariants
- **Never Log Secrets**: Logger implementations must reject or redact sensitive fields. Formatting utilities (`maskSecretValue`) replace secret contents with `********` or character-masked hashes.
- **Never Auto-Commit**: Extension adds `.env*` rules to `.gitignore` and warns if an untracked `.env` is detected.
- **Ephemeral Transfers**: In-transit shared payloads have configurable TTL (Time-To-Live, e.g. 24 hours) after which they are permanently deleted from the transfer relay.

---

## 4. End-to-End Data Flows

### 4.1 Granular Variable Selection & Preview Flow
1. Developer runs command `EnvShare: Select Environment Variables`.
2. Extension scans the workspace and parses `.env` files via `EnvParser`.
3. UI presents a clean list of variable names with checkboxes and comment inputs. Plaintext values are **never** rendered into the preview panel.
4. Developer checks desired variables (e.g. `DATABASE_URL`, `REDIS_PORT`), adds context notes, and clicks **Preview & Save**.
5. The extension stores the structured bundle in the `SecretVault`.

### 4.2 Peer-to-Peer Sharing Flow (Target for Phase 2)
1. **Selection**: Sender selects variables and recipient developer/group.
2. **Local Encryption**: Sender fetches recipient's public key from registry; encrypts the selected variable bundle using AES-256-GCM with an ephemeral session key wrapped via recipient's public key.
3. **Payload Relay**: Encrypted bundle and metadata uploaded to Transfer Service.
4. **Notification**: Recipient receives notification in VS Code.
5. **Decryption & Approval**: Recipient inspects variable names and comments (without revealing unaccepted values). On **Accept**, recipient's local private key decrypts the secrets and appends/updates their local `.env` or vault.

### 4.3 AI Secret Request Flow
1. AI coding agent detects missing environment variable `AWS_SECRET_ACCESS_KEY` during a scaffolding task.
2. Agent issues an `AISecretRequest` through the EnvShare extension hook.
3. EnvShare intercepts the request and creates a high-priority approval prompt in VS Code.
4. Developer reviews the prompt: `"AI Agent 'AutoCoder' is requesting AWS_SECRET_ACCESS_KEY for 'S3 client configuration' to be added to .env"`.
5. If approved, the value is securely fetched from the developer's Local Vault and appended to the workspace `.env`. The AI agent is notified of completion without exposing other secrets in the vault.

---

## 5. Domain Models Summary

| Interface | Description |
|---|---|
| `EnvironmentVariable` | Parsed environment variable containing key, optional value, line number, associated comment, and sensitivity classification. |
| `SecretMetadata` | Non-sensitive descriptor of a stored secret (ID, Key, Hash, Project, Environment, Version, Timestamps). |
| `Project` | Workspace project container grouping environments. |
| `Environment` | Target deployment environment (e.g., `development`, `staging`, `production`). |
| `Share` | Transfer record representing shared variables, status (`pending`, `accepted`, `rejected`), and expiration. |
| `ShareRecipient` | Recipient descriptor with acceptance status and timestamp. |
| `AccessRequest` | Outbound request from one developer asking another for specific variable keys. |
| `AISecretRequest` | Structured request emitted by an AI agent requiring explicit developer approval. |
| `AuditEvent` | Sanitized compliance audit record capturing actor, action, timestamp, and target resource. |
