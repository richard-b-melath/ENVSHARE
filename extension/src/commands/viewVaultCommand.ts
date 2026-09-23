import * as vscode from 'vscode';
import { ExtensionVaultService } from '../services/vaultService.js';
import { AuditService } from '../services/auditService.js';

export function registerViewVaultCommand(
  _vaultService: ExtensionVaultService,
  _auditService: AuditService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.viewVault', async (pickedKey?: string) => {
    await vscode.commands.executeCommand('envshare.viewVaultSecretDetails', pickedKey);
  });
}

