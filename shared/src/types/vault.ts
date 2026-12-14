/**
 * Vault interfaces and contracts for secure local secret storage.
 */

import { SecretMetadata } from './models.js';

/**
 * Secret vault storage interface.
 * Defines the contract for storing, retrieving, listing, and removing secrets locally.
 *
 * Implementation Note:
 * Implementations must keep ciphertext encrypted at rest and avoid leaking
 * plaintext into error logs or unencrypted memory dumps.
 */
export interface SecretVault {
  /**
   * Securely saves or updates a secret key-value pair with optional metadata.
   *
   * @param key Environment variable key (e.g. `DATABASE_URL`)
   * @param value Sensitive plaintext value
   * @param metadata Optional additional context metadata (comment, project, env)
   */
  setSecret(
    key: string,
    value: string,
    metadata?: Partial<Omit<SecretMetadata, 'id' | 'key' | 'version' | 'createdAt' | 'updatedAt'>>
  ): Promise<void>;

  /**
   * Retrieves the decrypted secret value for a given key.
   *
   * @param key Environment variable key
   * @returns Plaintext secret value or `undefined` if not present
   */
  getSecret(key: string): Promise<string | undefined>;

  /**
   * Deletes a secret from the vault.
   *
   * @param key Environment variable key
   * @returns `true` if secret was found and deleted, `false` otherwise
   */
  deleteSecret(key: string): Promise<boolean>;

  /**
   * Lists metadata for all secrets in the vault (does NOT return plaintext values).
   *
   * @returns Array of non-sensitive secret metadata objects
   */
  listSecrets(): Promise<SecretMetadata[]>;

  /**
   * Checks if a secret exists in the vault without decrypting or loading the full value.
   *
   * @param key Environment variable key
   * @returns `true` if present, `false` otherwise
   */
  hasSecret(key: string): Promise<boolean>;

  /**
   * Clears all secrets in the current vault instance.
   */
  clear(): Promise<void>;
}

/**
 * Stored representation of a secret in the encrypted local vault.
 */
export interface VaultEncryptedEntry {
  /** Non-sensitive metadata */
  metadata: SecretMetadata;

  /** Encrypted ciphertext (Hex or Base64) */
  ciphertext: string;

  /** Initialization vector / Nonce */
  iv: string;

  /** Authentication tag (for GCM/authenticated modes) */
  authTag: string;

  /** Salt used for key derivation (PBKDF2/scrypt) */
  salt: string;

  /** Explicit migration marker for AES-GCM Additional Authenticated Data */
  aadVersion?: 1;
}
