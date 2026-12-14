import * as vscode from 'vscode';
import * as crypto from 'crypto';
import * as fs from 'fs';
import {
  TransferRelayClient,
  TransferPackage,
  TransferDecryptedPayload,
  TransferVariable,
  TransferConflictResolution,
  EncryptedPayload,
  encryptTransferPayload,
  decryptTransferPayload,
  parseEnv,
  serializeEnv
} from '@envshare/shared';
import { IdentityService } from './identityService.js';
import { ExtensionVaultService } from './vaultService.js';
import { EnvDiscoveryService } from './envDiscoveryService.js';
import { AuditService } from './auditService.js';
import { ConflictItem } from '../ui/conflictResolver.js';

export interface CreateTransferOptions {
  variables: TransferVariable[];
  recipientId: string;
  projectName?: string;
  durationSeconds?: number;
  isOneTime?: boolean;
  passphrase?: string;
  recipientPublicKeyPem?: string;
}

export class ExtensionTransferService {
  private readonly relayClient: TransferRelayClient;
  private readonly identityService: IdentityService;
  private readonly vaultService: ExtensionVaultService;
  private readonly discoveryService: EnvDiscoveryService;
  private readonly auditService: AuditService;

  constructor(
    relayClient: TransferRelayClient,
    identityService: IdentityService,
    vaultService: ExtensionVaultService,
    discoveryService: EnvDiscoveryService,
    auditService: AuditService
  ) {
    this.relayClient = relayClient;
    this.identityService = identityService;
    this.vaultService = vaultService;
    this.discoveryService = discoveryService;
    this.auditService = auditService;
  }

  public getRelayClient(): TransferRelayClient {
    return this.relayClient;
  }

  public async createTransfer(options: CreateTransferOptions): Promise<TransferPackage> {
    const identity = this.identityService.getIdentity();
    const senderId = identity?.userId || 'unknown-sender';
    const transferId = crypto.randomUUID();
    const durationSeconds = options.durationSeconds || 86400; // 24 hours default
    const expiresAt = new Date(Date.now() + durationSeconds * 1000).toISOString();
    const createdAt = new Date().toISOString();
    const nonce = crypto.randomBytes(16).toString('hex');

    const innerPayload: TransferDecryptedPayload = {
      transferId,
      senderId,
      recipientId: options.recipientId,
      projectName: options.projectName,
      createdAt,
      expiresAt,
      nonce,
      variables: options.variables
    };

    let encryptedPayload: EncryptedPayload;

    if (options.passphrase) {
      // Passphrase derived mode
      encryptedPayload = encryptTransferPayload(innerPayload, {
        mode: 'scrypt-passphrase',
        passphrase: options.passphrase
      });
    } else {
      // Direct asymmetric ECDH mode: look up recipient public key
      let recipientKeyPem = options.recipientPublicKeyPem;

      if (!recipientKeyPem) {
        const recipientKeyRecord = await this.relayClient.getPublicKey(options.recipientId);
        if (recipientKeyRecord?.publicKeyPem) {
          recipientKeyPem = recipientKeyRecord.publicKeyPem;
        } else {
        // Fallback to user search by email or user ID
          const searchResults = await this.relayClient.searchUsers(options.recipientId);
          const match = searchResults.find(
            u => u.userId === options.recipientId || u.email.toLowerCase() === options.recipientId.toLowerCase()
          );
          if (match?.encryptionPublicKey) {
            recipientKeyPem = match.encryptionPublicKey;
          }
        }
      }

      if (!recipientKeyPem) {
        throw new Error(
          `Recipient "${options.recipientId}" has not registered a public key on the relay yet. Try sharing with a passphrase fallback.`
        );
      }

      encryptedPayload = encryptTransferPayload(innerPayload, {
        mode: 'ecdh-hkdf-p256',
        recipientPublicKeyPem: recipientKeyPem
      });
    }

    const variableNames = options.variables.map(v => v.key);

    const createdPackage = await this.relayClient.createTransfer({
      id: transferId,
      senderId,
      recipientId: options.recipientId,
      encrypted: encryptedPayload,
      variableCount: options.variables.length,
      variableNames,
      projectName: options.projectName,
      isOneTime: options.isOneTime ?? true,
      expiresAt
    });

    this.auditService.logEvent('transfer.created', 'transfer', transferId, {
      metadata: {
        recipientId: options.recipientId,
        variableCount: options.variables.length,
        variables: variableNames.join(','),
        isOneTime: options.isOneTime ?? true,
        expiresAt
      }
    });

    return createdPackage;
  }

  public async fetchAndDecryptTransfer(
    transferId: string,
    passphrase?: string
  ): Promise<{ transfer: TransferPackage; payload: TransferDecryptedPayload; conflicts: ConflictItem[] }> {
    const transfer = await this.relayClient.getTransfer(transferId);
    const identity = this.identityService.getIdentity();

    let decryptedPayload: TransferDecryptedPayload;

    if (transfer.encrypted.keyDerivationMode === 'ecdh-hkdf-p256') {
      if (!identity?.privateKeyPem) {
        throw new Error('Local identity private key not found. Please re-initialize EnvShare.');
      }
      decryptedPayload = decryptTransferPayload(
        transfer.encrypted,
        {
          transferId: transfer.id,
          senderId: transfer.senderId,
          recipientId: transfer.recipientId,
          expiresAt: transfer.expiresAt
        },
        {
          recipientPrivateKeyPem: identity.privateKeyPem
        }
      );
    } else {
      if (!passphrase) {
        throw new Error('Passphrase required to decrypt this transfer.');
      }
      decryptedPayload = decryptTransferPayload(
        transfer.encrypted,
        {
          transferId: transfer.id,
          senderId: transfer.senderId,
          recipientId: transfer.recipientId,
          expiresAt: transfer.expiresAt
        },
        {
          passphrase
        }
      );
    }

    this.auditService.logEvent('transfer.delivered', 'transfer', transfer.id, {
      metadata: {
        senderId: transfer.senderId,
        variableCount: (decryptedPayload.variables || []).length
      }
    });

    // Detect conflicts against local .env and vault
    const conflicts = await this.detectConflicts(decryptedPayload.variables || []);

    return {
      transfer,
      payload: decryptedPayload,
      conflicts
    };
  }

  public async applyAcceptedVariables(
    transfer: TransferPackage,
    payload: TransferDecryptedPayload,
    resolutions: TransferConflictResolution[],
    syncToEnv: boolean
  ): Promise<void> {
    const identity = this.identityService.getIdentity();

    // 1. Process and save to LocalEncryptedVault
    for (const res of resolutions) {
      if (res.action === 'skip') {
        continue;
      }
      const targetKey = res.action === 'rename' && res.renamedKey ? res.renamedKey : res.key;
      await this.vaultService.setSecret(targetKey, res.incomingValue, {
        comment: res.incomingComment || `Received from ${payload.senderId} via EnvShare`,
        projectId: payload.projectName || vscode.workspace.name
      });
    }

    // 2. Optionally sync into workspace .env
    if (syncToEnv) {
      await this.syncVariablesToWorkspaceEnv(resolutions, payload.senderId);
    }

    // 3. Mark transfer as accepted on relay
    try {
      await this.relayClient.acceptTransfer(transfer.id, identity?.userId || payload.recipientId);
    } catch {
      // Transfer might have already been resolved
    }

    this.auditService.logEvent('transfer.accepted', 'transfer', transfer.id, {
      metadata: {
        senderId: payload.senderId,
        appliedCount: resolutions.filter(r => r.action !== 'skip').length,
        syncedToEnv: syncToEnv
      }
    });
  }

  public async rejectTransfer(transferId: string, reason?: string): Promise<TransferPackage> {
    const identity = this.identityService.getIdentity();
    const result = await this.relayClient.rejectTransfer(
      transferId,
      identity?.userId || 'unknown',
      reason
    );
    this.auditService.logEvent('transfer.rejected', 'transfer', transferId, {
      metadata: { reason: reason || 'User rejected' }
    });
    return result;
  }

  public async revokeTransfer(transferId: string): Promise<TransferPackage> {
    const identity = this.identityService.getIdentity();
    const result = await this.relayClient.revokeTransfer(
      transferId,
      identity?.userId || 'unknown'
    );
    this.auditService.logEvent('transfer.revoked', 'transfer', transferId, {
      metadata: { transferId }
    });
    return result;
  }

  public async listInboundTransfers(): Promise<TransferPackage[]> {
    const identity = this.identityService.getIdentity();
    if (!identity?.userId) {
      return [];
    }
    return this.relayClient.listInboundTransfers(identity.userId);
  }

  public async listOutboundTransfers(): Promise<TransferPackage[]> {
    const identity = this.identityService.getIdentity();
    if (!identity?.userId) {
      return [];
    }
    return this.relayClient.listOutboundTransfers(identity.userId);
  }

  private async detectConflicts(variables: TransferVariable[]): Promise<ConflictItem[]> {
    const conflicts: ConflictItem[] = [];

    // Check workspace .env
    const workspaceFolders = vscode.workspace.workspaceFolders;
    let existingEnvMap: Record<string, string> = {};
    if (workspaceFolders && workspaceFolders.length > 0) {
      const defaultEnvUri = vscode.Uri.joinPath(workspaceFolders[0].uri, '.env');
      if (fs.existsSync(defaultEnvUri.fsPath)) {
        try {
          const content = await fs.promises.readFile(defaultEnvUri.fsPath, 'utf8');
          const parsed = parseEnv(content);
          for (const v of parsed.variables) {
            if (v.value !== undefined) {
              existingEnvMap[v.key] = v.value;
            }
          }
        } catch {
          // Ignore read errors
        }
      }
    }

    for (const v of variables) {
      const vaultedVal = await this.vaultService.getSecret(v.key);
      const envVal = existingEnvMap[v.key];
      const existingVal = vaultedVal !== undefined ? vaultedVal : envVal;

      if (existingVal !== undefined && existingVal !== v.value) {
        conflicts.push({
          key: v.key,
          incomingValue: v.value,
          incomingComment: v.comment,
          existingValue: existingVal
        });
      }
    }

    return conflicts;
  }

  private async syncVariablesToWorkspaceEnv(
    resolutions: TransferConflictResolution[],
    senderId: string
  ): Promise<void> {
    const workspaceFolders = vscode.workspace.workspaceFolders;
    if (!workspaceFolders || workspaceFolders.length === 0) {
      return;
    }

    const defaultEnvUri = vscode.Uri.joinPath(workspaceFolders[0].uri, '.env');
    let content = '';
    if (fs.existsSync(defaultEnvUri.fsPath)) {
      content = await fs.promises.readFile(defaultEnvUri.fsPath, 'utf8');
    }

    const parsed = parseEnv(content);
    const existingVarMap = new Map(parsed.variables.map(v => [v.key, v]));

    for (const res of resolutions) {
      if (res.action === 'skip' || res.action === 'keep_existing') {
        continue;
      }

      const targetKey = res.action === 'rename' && res.renamedKey ? res.renamedKey : res.key;
      const commentText = res.incomingComment || `Received from ${senderId} via EnvShare`;

      if (existingVarMap.has(targetKey)) {
        const existing = existingVarMap.get(targetKey)!;
        existing.value = res.incomingValue;
        existing.comment = commentText;
      } else {
        parsed.variables.push({
          key: targetKey,
          value: res.incomingValue,
          comment: commentText
        });
      }
    }

    const updatedContent = serializeEnv(parsed.variables);
    await fs.promises.writeFile(defaultEnvUri.fsPath, updatedContent, 'utf8');
    await this.discoveryService.scanWorkspace();
  }
}
