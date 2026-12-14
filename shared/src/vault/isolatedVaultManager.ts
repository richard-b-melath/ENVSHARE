/**
 * User-Isolated Local Encrypted Vault Manager.
 *
 * Ensures that local vault secrets belong strictly to the authenticated EnvShare userId.
 * Prevents cross-account data leakage across login/logout cycles on the same machine.
 */

import * as crypto from 'crypto';
import { SecretMetadata } from '../types/models.js';
import { SecretVault } from '../types/vault.js';
import { LocalEncryptedVault } from './localEncryptedVault.js';

export interface VaultSecretStorageAdapter {
  get(key: string): Promise<string | undefined>;
  store(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

export interface VaultFileStorageAdapter {
  readVault(safeId: string): Promise<string | null>;
  writeVault(safeId: string, data: string): Promise<void>;
  readLegacyVault?(): Promise<string | null>;
  markLegacyVaultMigrated?(): Promise<void>;
}

export interface IsolatedVaultManagerOptions {
  secretStorage: VaultSecretStorageAdapter;
  fileStorage: VaultFileStorageAdapter;
}

export class IsolatedVaultManager implements SecretVault {
  private readonly secretStorage: VaultSecretStorageAdapter;
  private readonly fileStorage: VaultFileStorageAdapter;

  private activeUserId: string | null = null;
  private activeVault: LocalEncryptedVault | null = null;

  constructor(options: IsolatedVaultManagerOptions) {
    this.secretStorage = options.secretStorage;
    this.fileStorage = options.fileStorage;
  }

  /**
   * Computes a deterministic, collision-resistant, filesystem-safe identifier for a given userId.
   * Avoids special characters, path traversal, and raw email exposure on disk.
   */
  public static safeUserId(userId: string): string {
    const clean = (userId || '').trim();
    if (!clean) {
      throw new Error('Invalid userId: cannot compute vault storage key for empty identifier.');
    }
    return crypto.createHash('sha256').update(clean, 'utf8').digest('hex').slice(0, 32);
  }

  /**
   * Switches the active authenticated user context.
   *
   * @param userId The authenticated user ID, or `null` if the user logged out.
   */
  public async switchUser(userId: string | null): Promise<void> {
    // 1. Clear any active in-memory state
    this.activeUserId = null;
    this.activeVault = null;

    if (!userId || !userId.trim()) {
      return;
    }

    const cleanUserId = userId.trim();
    const safeId = IsolatedVaultManager.safeUserId(cleanUserId);
    const secretKey = `envshare.vault.masterSeed.${safeId}`;

    // 2. Retrieve or generate isolated per-user master seed
    let masterSeed = await this.secretStorage.get(secretKey);
    if (!masterSeed) {
      masterSeed = crypto.randomBytes(32).toString('hex');
      await this.secretStorage.store(secretKey, masterSeed);
    }

    // 3. Initialize isolated vault for this user
    const adapter = {
      load: async (): Promise<string | null> => {
        return this.fileStorage.readVault(safeId);
      },
      save: async (data: string): Promise<void> => {
        await this.fileStorage.writeVault(safeId, data);
      }
    };

    const vault = new LocalEncryptedVault({
      masterKeySeed: masterSeed,
      accountIdentity: cleanUserId,
      storageAdapter: adapter
    });

    await vault.init();

    this.activeUserId = cleanUserId;
    this.activeVault = vault;
  }

  public getActiveUserId(): string | null {
    return this.activeUserId;
  }

  public isAuthenticated(): boolean {
    return this.activeUserId !== null && this.activeVault !== null;
  }

  private getActiveVault(): LocalEncryptedVault {
    if (!this.activeUserId || !this.activeVault) {
      throw new Error('Cannot access vault: No authenticated user session.');
    }
    return this.activeVault;
  }

  // --- SecretVault Implementation ---

  public async setSecret(
    key: string,
    value: string,
    metadata?: Partial<Omit<SecretMetadata, 'id' | 'key' | 'version' | 'createdAt' | 'updatedAt'>>
  ): Promise<void> {
    const vault = this.getActiveVault();
    await vault.setSecret(key, value, {
      ...metadata,
      createdBy: this.activeUserId || metadata?.createdBy
    });
  }

  public async getSecret(key: string): Promise<string | undefined> {
    const vault = this.getActiveVault();
    return vault.getSecret(key);
  }

  public async deleteSecret(key: string): Promise<boolean> {
    const vault = this.getActiveVault();
    return vault.deleteSecret(key);
  }

  public async listSecrets(): Promise<SecretMetadata[]> {
    if (!this.activeUserId || !this.activeVault) {
      // Safe fallback for UI rendering when unauthenticated without throwing unhandled exceptions
      return [];
    }
    return this.activeVault.listSecrets();
  }

  public async hasSecret(key: string): Promise<boolean> {
    const vault = this.getActiveVault();
    return vault.hasSecret(key);
  }

  public async clear(): Promise<void> {
    const vault = this.getActiveVault();
    await vault.clear();
  }

  // --- Legacy Vault Handling ---

  /**
   * Checks if an unmigrated legacy single vault exists on this machine.
   */
  public async hasLegacyVault(): Promise<boolean> {
    if (!this.fileStorage.readLegacyVault) {
      return false;
    }
    try {
      const raw = await this.fileStorage.readLegacyVault();
      if (!raw || !raw.trim()) {
        return false;
      }
      const parsed = JSON.parse(raw);
      return Object.keys(parsed).length > 0;
    } catch {
      return false;
    }
  }

  /**
   * Explicitly migrates secrets from the legacy single vault into the current authenticated user's vault.
   */
  public async importLegacyVault(): Promise<{ importedCount: number }> {
    const activeVault = this.getActiveVault();

    if (!this.fileStorage.readLegacyVault) {
      throw new Error('Legacy vault reading is not supported by current storage adapter.');
    }

    const legacyRaw = await this.fileStorage.readLegacyVault();
    if (!legacyRaw || !legacyRaw.trim()) {
      return { importedCount: 0 };
    }

    const legacySeed =
      (await this.secretStorage.get('envshare.vault.masterSeed')) ||
      'envshare-local-master-dev-seed-phase1';

    // Open legacy vault in read-only adapter
    const legacyVault = new LocalEncryptedVault({
      masterKeySeed: legacySeed,
      storageAdapter: {
        load: async () => legacyRaw,
        save: async () => {
          /* no-op */
        }
      }
    });

    await legacyVault.init();
    const secrets = await legacyVault.listSecrets();

    let count = 0;
    for (const meta of secrets) {
      const val = await legacyVault.getSecret(meta.key);
      if (typeof val === 'string') {
        await activeVault.setSecret(meta.key, val, {
          comment: meta.comment,
          projectId: meta.projectId,
          environmentId: meta.environmentId
        });
        count++;
      }
    }

    // Mark as migrated
    if (this.fileStorage.markLegacyVaultMigrated) {
      await this.fileStorage.markLegacyVaultMigrated();
    }

    return { importedCount: count };
  }
}
