import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import {
  IsolatedVaultManager,
  SecretMetadata,
  SecretVault,
  VaultFileStorageAdapter,
  VaultSecretStorageAdapter
} from '@envshare/shared';
import { AuditService } from './auditService.js';

export class ExtensionVaultService implements SecretVault {
  private readonly context: vscode.ExtensionContext;
  private readonly auditService: AuditService;
  private readonly manager: IsolatedVaultManager;
  private readonly vaultsRootDir: string;
  private readonly legacyFilePath: string;

  constructor(context: vscode.ExtensionContext, auditService: AuditService) {
    this.context = context;
    this.auditService = auditService;

    const storageUri = context.globalStorageUri;
    if (!fs.existsSync(storageUri.fsPath)) {
      fs.mkdirSync(storageUri.fsPath, { recursive: true });
    }

    this.vaultsRootDir = path.join(storageUri.fsPath, 'vaults');
    if (!fs.existsSync(this.vaultsRootDir)) {
      fs.mkdirSync(this.vaultsRootDir, { recursive: true });
    }

    this.legacyFilePath = path.join(storageUri.fsPath, 'envshare_local_vault.enc.json');

    const secretStorageAdapter: VaultSecretStorageAdapter = {
      get: async (key: string): Promise<string | undefined> => {
        return this.context.secrets.get(key);
      },
      store: async (key: string, value: string): Promise<void> => {
        await this.context.secrets.store(key, value);
      },
      delete: async (key: string): Promise<void> => {
        await this.context.secrets.delete(key);
      }
    };

    const fileStorageAdapter: VaultFileStorageAdapter = {
      readVault: async (safeId: string): Promise<string | null> => {
        const filePath = this.getVaultFilePath(safeId);
        if (fs.existsSync(filePath)) {
          return fs.promises.readFile(filePath, 'utf8');
        }
        return null;
      },
      writeVault: async (safeId: string, data: string): Promise<void> => {
        const userDir = path.join(this.vaultsRootDir, safeId);
        if (!fs.existsSync(userDir)) {
          await fs.promises.mkdir(userDir, { recursive: true });
        }
        const filePath = path.join(userDir, 'vault.enc.json');
        await fs.promises.writeFile(filePath, data, 'utf8');
      },
      readLegacyVault: async (): Promise<string | null> => {
        if (fs.existsSync(this.legacyFilePath)) {
          return fs.promises.readFile(this.legacyFilePath, 'utf8');
        }
        return null;
      },
      markLegacyVaultMigrated: async (): Promise<void> => {
        if (fs.existsSync(this.legacyFilePath)) {
          const backupPath = `${this.legacyFilePath}.migrated`;
          await fs.promises.rename(this.legacyFilePath, backupPath);
        }
      }
    };

    this.manager = new IsolatedVaultManager({
      secretStorage: secretStorageAdapter,
      fileStorage: fileStorageAdapter
    });
  }

  private getVaultFilePath(safeId: string): string {
    return path.join(this.vaultsRootDir, safeId, 'vault.enc.json');
  }

  public async initialize(initialUserId?: string | null): Promise<void> {
    await this.manager.switchUser(initialUserId || null);
  }

  public async switchUser(userId: string | null): Promise<void> {
    await this.manager.switchUser(userId);
  }

  public getActiveUserId(): string | null {
    return this.manager.getActiveUserId();
  }

  public isAuthenticated(): boolean {
    return this.manager.isAuthenticated();
  }

  public async hasLegacyVault(): Promise<boolean> {
    return this.manager.hasLegacyVault();
  }

  public async importLegacyVault(): Promise<{ importedCount: number }> {
    const res = await this.manager.importLegacyVault();
    this.auditService.logEvent('secret.created', 'secret', 'legacy_import', {
      metadata: { importedCount: res.importedCount }
    });
    return res;
  }

  public async setSecret(
    key: string,
    value: string,
    metadata?: Partial<Omit<SecretMetadata, 'id' | 'key' | 'version' | 'createdAt' | 'updatedAt'>>
  ): Promise<void> {
    await this.manager.setSecret(key, value, metadata);
    this.auditService.logEvent('secret.created', 'secret', key, {
      metadata: { key, hasComment: Boolean(metadata?.comment) }
    });
  }

  public async getSecret(key: string): Promise<string | undefined> {
    return this.manager.getSecret(key);
  }

  public async deleteSecret(key: string): Promise<boolean> {
    const result = await this.manager.deleteSecret(key);
    if (result) {
      this.auditService.logEvent('secret.deleted', 'secret', key, {
        metadata: { key }
      });
    }
    return result;
  }

  public async listSecrets(): Promise<SecretMetadata[]> {
    const list = await this.manager.listSecrets();
    if (list.length > 0) {
      this.auditService.logEvent('secret.viewed_metadata', 'secret', 'all', {
        metadata: { count: list.length }
      });
    }
    return list;
  }

  public async hasSecret(key: string): Promise<boolean> {
    return this.manager.hasSecret(key);
  }

  public async clear(): Promise<void> {
    await this.manager.clear();
  }
}

