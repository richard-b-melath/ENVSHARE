# Change Log

All notable changes to the "EnvShare" extension will be documented in this file.

## [0.2.1] - Initial Release Preparation

### Added
* **Per-User Local Encrypted Vault**:
  * Local vault storage partitioned by authenticated `userId` under `globalStorageUri/vaults/<safeUserId>/vault.enc.json`.
  * Isolated master derivation seeds stored in VS Code `SecretStorage` (`envshare.vault.masterSeed.<safeUserId>`).
  * Invariant enforcement: Unauthenticated sessions cannot access or modify personal vault secrets.
  * Explicit legacy single-vault migration flow (`envshare.importLegacyVault`).
* **Vault Eye & Secret Details UX**:
  * Stored vault variables masked by default (`••••••••`).
  * Inline Eye (`$(eye)` / `$(eye-closed)`) toggle for ephemeral in-memory value inspection.
  * Interactive Secret Details dialog with metadata inspection (fingerprints, versions, comments, size).
  * Explicit **Copy Secret Value** action with safe notification without echoing secret values in logs.
* **Email-First Authentication & Onboarding**:
  * Email-first login flow with 6-digit email OTP verification.
  * Intelligent onboarding: Automatically skips name prompts for existing verified accounts.
  * Name prompt (`What should we call you?`) for new accounts.
* **Settings & Profile Management**:
  * Inline display name editing (`PUT /users/me/name`) with real-time UI updates.
  * Preserves user ID, email, and cryptographic keypairs across name updates.
* **Zero-Knowledge Transfer Relay**:
  * Client-side end-to-end encryption using ECDH NIST P-256 and AES-256-GCM.
  * Interactive conflict resolution and variable import for inbound transfers.
  * One-time consumable transfer policy and auto-expiration options.
  * Search verified recipients by name or email.
* **Configurable Backend Endpoint**:
  * Unified `envshare.backendUrl` setting to easily switch between local development relay and Render-hosted instances.
