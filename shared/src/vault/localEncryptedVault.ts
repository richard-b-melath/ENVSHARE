/**
 * Local Encrypted Vault Implementation.
 *
 * Implements the SecretVault interface with local encrypted storage.
 *
 * NOTE ON CRYPTOGRAPHY (Phase 1):
 * This implementation uses standard authenticated encryption (AES-256-GCM with PBKDF2
 * key derivation) as a secure-looking architectural foundation. It is designed to demonstrate
 * clean interface contracts, zero-leak error handling, and encrypted-at-rest storage.
 * In Phase 2, the master derivation key will be backed by hardware OS Keychains
 * (via VS Code SecretStorage / keytar) and asymmetric ECDH key exchange.
 */

import * as crypto from 'crypto';
import { SecretMetadata } from '../types/models.js';
import { SecretVault, VaultEncryptedEntry } from '../types/vault.js';
import { validateEnvKey, validateComment } from '../validation/validators.js';

export interface LocalEncryptedVaultOptions {
  /** Optional master passphrase or key seed for PBKDF2 */
  masterKeySeed?: string;
  /** Storage adapter hook to persist raw encrypted json state */
  storageAdapter?: {
    load(): Promise<string | null>;
    save(data: string): Promise<void>;
  };
  /** Stable authenticated identity used to bind vault entries */
  accountIdentity?: string;
}

export class LocalEncryptedVault implements SecretVault {
  private readonly entries = new Map<string, VaultEncryptedEntry>();
  private readonly masterKeySeed: string;
  private readonly storageAdapter?: LocalEncryptedVaultOptions['storageAdapter'];
  private readonly accountIdentity?: string;

  // Cryptographic constants
  private static readonly ALGORITHM = 'aes-256-gcm';
  private static readonly PBKDF2_ITERATIONS = 100_000;
  private static readonly KEY_LENGTH = 32; // 256 bits
  private static readonly IV_LENGTH = 16; // 128 bits
  private static readonly SALT_LENGTH = 16;

  constructor(options: LocalEncryptedVaultOptions = {}) {
    this.masterKeySeed = options.masterKeySeed || 'envshare-local-master-dev-seed-phase1';
    this.storageAdapter = options.storageAdapter;
    this.accountIdentity = options.accountIdentity;
  }

  /**
   * Initializes the vault by loading encrypted state from storage adapter if configured.
   */
  public async init(): Promise<void> {
    if (this.storageAdapter) {
      try {
        const raw = await this.storageAdapter.load();
        if (raw) {
          const parsed = JSON.parse(raw) as Record<string, VaultEncryptedEntry>;
          this.entries.clear();
          for (const [k, v] of Object.entries(parsed)) {
            this.entries.set(k, v);
          }
        }
      } catch (err) {
        // Defensive error handling: never leak raw content or sensitive details in error
        throw new Error('Failed to initialize encrypted vault from storage adapter.');
      }
    }
  }

  public async setSecret(
    key: string,
    value: string,
    metadata?: Partial<Omit<SecretMetadata, 'id' | 'key' | 'version' | 'createdAt' | 'updatedAt'>>
  ): Promise<void> {
    const keyValidation = validateEnvKey(key);
    if (!keyValidation.valid) {
      throw new Error(keyValidation.error || 'Invalid secret key.');
    }

    const commentValidation = validateComment(metadata?.comment);
    if (!commentValidation.valid) {
      throw new Error(commentValidation.error || 'Invalid secret comment.');
    }

    if (typeof value !== 'string') {
      throw new Error('Secret value must be a string.');
    }

    const existing = this.entries.get(key);
    const version = existing ? existing.metadata.version + 1 : 1;
    const now = new Date().toISOString();

    // Encrypt the value
    const encrypted = this.encrypt(value, key, version);

    // Compute non-reversible SHA-256 digest of plaintext for metadata integrity verification
    const fingerprint = crypto.createHash('sha256').update(value).digest('hex').slice(0, 16);

    const fullMetadata: SecretMetadata = {
      id: existing?.metadata.id || crypto.randomUUID(),
      key,
      comment: metadata?.comment,
      projectId: metadata?.projectId,
      environmentId: metadata?.environmentId,
      version,
      fingerprint,
      sizeBytes: Buffer.byteLength(value, 'utf8'),
      createdAt: existing?.metadata.createdAt || now,
      updatedAt: now,
      createdBy: metadata?.createdBy
    };

    const entry: VaultEncryptedEntry = {
      metadata: fullMetadata,
      ciphertext: encrypted.ciphertext,
      iv: encrypted.iv,
      authTag: encrypted.authTag,
      salt: encrypted.salt,
      aadVersion: 1
    };

    this.entries.set(key, entry);
    await this.persist();
  }

  public async getSecret(key: string): Promise<string | undefined> {
    const entry = this.entries.get(key);
    if (!entry) {
      return undefined;
    }

    try {
      return this.decrypt(entry);
    } catch {
      // Never expose cryptographic exception internals that might leak side-channels
      throw new Error(`Failed to decrypt secret for key "${key}". Master key mismatch or data corruption.`);
    }
  }

  public async deleteSecret(key: string): Promise<boolean> {
    const existed = this.entries.delete(key);
    if (existed) {
      await this.persist();
    }
    return existed;
  }

  public async listSecrets(): Promise<SecretMetadata[]> {
    const result: SecretMetadata[] = [];
    for (const entry of this.entries.values()) {
      // Return a shallow copy of metadata, never exposing ciphertext or plaintext
      result.push({ ...entry.metadata });
    }
    return result;
  }

  public async hasSecret(key: string): Promise<boolean> {
    return this.entries.has(key);
  }

  public async clear(): Promise<void> {
    this.entries.clear();
    await this.persist();
  }

  // --- Internal Cryptographic Engine Scaffold ---

  private deriveKey(salt: Buffer): Buffer {
    return crypto.pbkdf2Sync(
      this.masterKeySeed,
      salt,
      LocalEncryptedVault.PBKDF2_ITERATIONS,
      LocalEncryptedVault.KEY_LENGTH,
      'sha512'
    );
  }

  private computeAAD(key: string, version: number): Buffer | null {
    if (!this.accountIdentity) {
      return null;
    }
    const accountHash = crypto.createHash('sha256').update(this.accountIdentity, 'utf8').digest('hex');
    return Buffer.from(JSON.stringify({
      aadVersion: 1,
      account: accountHash,
      key,
      version
    }), 'utf8');
  }

  private encrypt(
    plaintext: string,
    key: string,
    version: number
  ): { ciphertext: string; iv: string; authTag: string; salt: string } {
    const salt = crypto.randomBytes(LocalEncryptedVault.SALT_LENGTH);
    const iv = crypto.randomBytes(LocalEncryptedVault.IV_LENGTH);
    const derivedKey = this.deriveKey(salt);

    const cipher = crypto.createCipheriv(LocalEncryptedVault.ALGORITHM, derivedKey, iv);
    const aad = this.computeAAD(key, version);
    if (aad) {
      cipher.setAAD(aad);
    }
    let ciphertext = cipher.update(plaintext, 'utf8', 'hex');
    ciphertext += cipher.final('hex');
    const authTag = cipher.getAuthTag().toString('hex');

    return {
      ciphertext,
      iv: iv.toString('hex'),
      authTag,
      salt: salt.toString('hex')
    };
  }

  private decrypt(entry: VaultEncryptedEntry): string {
    const salt = Buffer.from(entry.salt, 'hex');
    const iv = Buffer.from(entry.iv, 'hex');
    const authTag = Buffer.from(entry.authTag, 'hex');
    const key = this.deriveKey(salt);

    const decipher = crypto.createDecipheriv(LocalEncryptedVault.ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    if (entry.aadVersion === 1) {
      const aad = this.computeAAD(entry.metadata.key, entry.metadata.version);
      if (aad) {
        decipher.setAAD(aad);
      }
    }

    let plaintext = decipher.update(entry.ciphertext, 'hex', 'utf8');
    plaintext += decipher.final('utf8');
    return plaintext;
  }

  private async persist(): Promise<void> {
    if (this.storageAdapter) {
      const stateObj: Record<string, VaultEncryptedEntry> = {};
      for (const [k, v] of this.entries.entries()) {
        stateObj[k] = v;
      }
      await this.storageAdapter.save(JSON.stringify(stateObj, null, 2));
    }
  }
}
