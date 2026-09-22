/**
 * Phase 2 Zero-Knowledge Transfer Protocol Types.
 *
 * Security Invariant:
 * Secret values and private keys MUST NEVER be sent in cleartext to the relay server.
 * The server only receives encrypted payloads, authentication tags, nonces, and metadata.
 */

export type TransferStatus = 'pending' | 'accepted' | 'rejected' | 'revoked' | 'expired';

export type KeyDerivationMode = 'ecdh-hkdf-p256' | 'pbkdf2-passphrase';

/**
 * Encrypted payload containing ciphertext and cryptographic headers.
 */
export interface EncryptedPayload {
  /** Hex-encoded ciphertext encrypted with AES-256-GCM */
  ciphertext: string;

  /** Hex-encoded 128-bit or 96-bit Initialization Vector */
  iv: string;

  /** Hex-encoded 128-bit GCM Authentication Tag */
  authTag: string;

  /** Hex-encoded cryptographic salt */
  salt: string;

  /** Ephemeral ECDH Public Key (SPKI PEM) when using asymmetric mode */
  ephemeralPublicKeyPem?: string;

  /** Key derivation method used to produce the Transfer Encryption Key (TEK) */
  keyDerivationMode: KeyDerivationMode;
}

/**
 * Plaintext environment variable inside the decrypted transfer payload.
 */
export interface TransferVariable {
  key: string;
  value: string;
  comment?: string;
  tags?: string[];
}

/**
 * The inner plaintext structure that is encrypted inside the TransferPackage.
 * Never seen by the relay server.
 */
export interface TransferDecryptedPayload {
  /** Transfer UUID for cross-transfer swap prevention */
  transferId: string;

  /** Sender user identifier (email, handle, or user ID) */
  senderId: string;

  /** Recipient user identifier for strict recipient binding */
  recipientId: string;

  /** Associated project name or ID */
  projectName?: string;

  /** ISO 8601 creation timestamp */
  createdAt: string;

  /** ISO 8601 expiration timestamp */
  expiresAt: string;

  /** Random replay-prevention nonce */
  nonce: string;

  /** The decrypted variables */
  variables: TransferVariable[];
}

/**
 * The transfer package transmitted to and stored by the relay server.
 */
export interface TransferPackage {
  /** Unique transfer UUID */
  id: string;

  /** Sender identifier */
  senderId: string;

  /** Intended recipient identifier */
  recipientId: string;

  /** Current transfer status */
  status: TransferStatus;

  /** The encrypted payload container */
  encrypted: EncryptedPayload;

  /** Number of variables in this transfer */
  variableCount: number;

  /** Non-secret variable key names for UI preview without plaintext leaks */
  variableNames: string[];

  /** Optional non-secret project label */
  projectName?: string;

  /** Whether the transfer is destroyed upon first successful acceptance */
  isOneTime: boolean;

  /** ISO 8601 creation timestamp */
  createdAt: string;

  /** ISO 8601 expiration timestamp */
  expiresAt: string;

  /** ISO 8601 timestamp of acceptance/rejection/revocation */
  resolvedAt?: string;
}

/**
 * Request payload sent to POST /transfers.
 */
export interface CreateTransferRequest {
  id: string;
  senderId: string;
  recipientId: string;
  encrypted: EncryptedPayload;
  variableCount: number;
  variableNames: string[];
  projectName?: string;
  isOneTime: boolean;
  expiresAt: string;
}

/**
 * Public key record retrieved from GET /keys/{userId}.
 */
export interface PublicKeyRecordDto {
  userId: string;
  publicKeyPem: string;
  fingerprint: string;
  createdAt: string;
}

/**
 * User Identity Keypair (ECDH P-256).
 * Private key is stored locally in OS SecretStorage / Keychain, NEVER sent to server.
 */
export interface UserIdentityKeyPair {
  userId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprint: string;
  createdAt: string;
}

/**
 * Conflict resolution action for when a received variable already exists in .env or vault.
 */
export type TransferConflictAction = 'overwrite' | 'skip' | 'keep_existing' | 'rename';

export interface TransferConflictResolution {
  key: string;
  incomingValue: string;
  incomingComment?: string;
  existingValue?: string;
  existingComment?: string;
  action: TransferConflictAction;
  renamedKey?: string;
}
