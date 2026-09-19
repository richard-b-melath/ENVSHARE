import * as vscode from 'vscode';
import * as path from 'path';
import * as fs from 'fs';
import { LocalEncryptedVault, SecretMetadata, SecretVault } from '@envshare/shared';
import { AuditService } from './auditService.js';

export class ExtensionVaultService implements SecretVault {
  private vault!: LocalEncryptedVault;
  private readonly context: vscode.ExtensionContext;
  private readonly auditService: AuditService;
  private readonly storageFilePath: string;

  constructor(context: vscode.ExtensionContext, auditService: AuditService) {
    this.context = context;
    this.auditService = auditService;

    // Ensure storage directory exists
    const storageUri = context.globalStorageUri;
    if (!fs.existsSync(storageUri.fsPath)) {
      fs.mkdirSync(storageUri.fsPath, { recursive: true });
    }
    this.storageFilePath = path.join(storageUri.fsPath, 'envshare_local_vault.enc.json');
  }

  public async initialize(): Promise<void> {
    // Obtain or generate a local storage seed from VS Code SecretStorage
    let masterSeed = await this.context.secrets.get('envshare.vault.masterSeed');
    if (!masterSeed) {
      masterSeed = 'envshare-seed-' + Math.random().toString(36).slice(2) + Date.now().toString(36);
      await this.context.secrets.store('envshare.vault.masterSeed', masterSeed);
    }

    const adapter = {
      load: async (): Promise<string | null> => {
        if (fs.existsSync(this.storageFilePath)) {
          return fs.promises.readFile(this.storageFilePath, 'utf8');
        }
        return null;
      },
      save: async (data: string): Promise<void> => {
        await fs.promises.writeFile(this.storageFilePath, data, 'utf8');
      }
    };

    this.vault = new LocalEncryptedVault({
      masterKeySeed: masterSeed,
      storageAdapter: adapter
    });

    await this.vault.init();
  }

  public async setSecret(
    key: string,
    value: string,
    metadata?: Partial<Omit<SecretMetadata, 'id' | 'key' | 'version' | 'createdAt' | 'updatedAt'>>
  ): Promise<void> {
    await this.vault.setSecret(key, value, metadata);
    this.auditService.logEvent('secret.created', 'secret', key, {
      metadata: { key, hasComment: Boolean(metadata?.comment) }
    });
  }

  public async getSecret(key: string): Promise<string | undefined> {
    return this.vault.getSecret(key);
  }

  public async deleteSecret(key: string): Promise<boolean> {
    const result = await this.vault.deleteSecret(key);
    if (result) {
      this.auditService.logEvent('secret.deleted', 'secret', key, {
        metadata: { key }
      });
    }
    return result;
  }

  public async listSecrets(): Promise<SecretMetadata[]> {
    const list = await this.vault.listSecrets();
    this.auditService.logEvent('secret.viewed_metadata', 'secret', 'all', {
      metadata: { count: list.length }
    });
    return list;
  }

  public async hasSecret(key: string): Promise<boolean> {
    return this.vault.hasSecret(key);
  }

  public async clear(): Promise<void> {
    await this.vault.clear();
  }
}
