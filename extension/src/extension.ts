import * as vscode from 'vscode';
import { EnvDiscoveryService } from './services/envDiscoveryService.js';
import { AuditService } from './services/auditService.js';
import { ExtensionVaultService } from './services/vaultService.js';
import {
  EnvFilesTreeDataProvider,
  VaultTreeDataProvider,
  RequestsTreeDataProvider,
  EnvTreeItem
} from './ui/envTreeDataProvider.js';
import { registerSelectVariablesCommand } from './commands/selectVariablesCommand.js';
import { registerViewVaultCommand } from './commands/viewVaultCommand.js';
import { registerShareVariablesCommand } from './commands/shareVariablesCommand.js';
import { registerRequestVariablesCommand } from './commands/requestVariablesCommand.js';
import { registerAiSecretRequestCommand } from './commands/aiSecretRequestCommand.js';

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  // 1. Initialize core services
  const auditService = new AuditService();
  context.subscriptions.push(auditService);

  const vaultService = new ExtensionVaultService(context, auditService);
  await vaultService.initialize();

  const discoveryService = new EnvDiscoveryService();
  context.subscriptions.push(discoveryService);

  // Scan workspace for initial .env discovery
  await discoveryService.scanWorkspace();

  // 2. Register UI Tree Views
  const envTreeProvider = new EnvFilesTreeDataProvider(discoveryService);
  const vaultTreeProvider = new VaultTreeDataProvider(vaultService);
  const requestsTreeProvider = new RequestsTreeDataProvider();

  context.subscriptions.push(
    vscode.window.registerTreeDataProvider('envshare.envFilesView', envTreeProvider),
    vscode.window.registerTreeDataProvider('envshare.vaultView', vaultTreeProvider),
    vscode.window.registerTreeDataProvider('envshare.requestsView', requestsTreeProvider)
  );

  // 3. Register Commands
  context.subscriptions.push(
    registerSelectVariablesCommand(context, discoveryService, vaultService, auditService),
    registerViewVaultCommand(vaultService, auditService),
    registerShareVariablesCommand(vaultService, auditService),
    registerRequestVariablesCommand(auditService),
    registerAiSecretRequestCommand(vaultService, discoveryService, auditService)
  );

  // Refresh command
  context.subscriptions.push(
    vscode.commands.registerCommand('envshare.refresh', async () => {
      await discoveryService.scanWorkspace();
      envTreeProvider.refresh();
      vaultTreeProvider.refresh();
      requestsTreeProvider.refresh();
    })
  );

  // Context menu command: Add variable directly to vault
  context.subscriptions.push(
    vscode.commands.registerCommand('envshare.addSecretToVault', async (item: EnvTreeItem) => {
      const envVar = item.data?.envVar;
      if (envVar && typeof envVar.value === 'string') {
        await vaultService.setSecret(envVar.key, envVar.value, {
          comment: envVar.comment,
          projectId: vscode.workspace.name
        });
        vscode.window.showInformationMessage(`Added "${envVar.key}" to Local Encrypted Vault.`);
        vaultTreeProvider.refresh();
      }
    })
  );

  // Context menu command: Delete secret from vault
  context.subscriptions.push(
    vscode.commands.registerCommand('envshare.deleteSecretFromVault', async (item: EnvTreeItem) => {
      if (item.data?.vaultMeta) {
        const key = item.data.vaultMeta.key;
        const confirm = await vscode.window.showWarningMessage(
          `Delete "${key}" from Local Vault?`,
          { modal: true },
          'Delete'
        );
        if (confirm === 'Delete') {
          await vaultService.deleteSecret(key);
          vaultTreeProvider.refresh();
          vscode.window.showInformationMessage(`Deleted "${key}" from Local Vault.`);
        }
      }
    })
  );

  // Initial audit log
  auditService.logEvent('secret.viewed_metadata', 'project', vscode.workspace.name || 'default', {
    metadata: { extensionVersion: '0.1.0' }
  });
}

export function deactivate(): void {
  // Cleanup if needed
}
