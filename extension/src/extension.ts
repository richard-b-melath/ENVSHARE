import * as vscode from 'vscode';
import { TransferRelayClient } from '@envshare/shared';
import { EnvDiscoveryService } from './services/envDiscoveryService.js';
import { AuditService } from './services/auditService.js';
import { ExtensionVaultService } from './services/vaultService.js';
import { IdentityService } from './services/identityService.js';
import { AuthService } from './services/authService.js';
import { ExtensionTransferService } from './services/transferService.js';
import {
  EnvFilesTreeDataProvider,
  VaultTreeDataProvider,
  RequestsTreeDataProvider,
  EnvTreeItem
} from './ui/envTreeDataProvider.js';
import { registerSelectVariablesCommand } from './commands/selectVariablesCommand.js';
import { registerViewVaultCommand } from './commands/viewVaultCommand.js';
import { registerShareVariablesCommand } from './commands/shareVariablesCommand.js';
import { registerReceiveTransferCommand } from './commands/receiveTransferCommand.js';
import { registerMyTransfersCommand } from './commands/myTransfersCommand.js';
import { registerRevokeTransferCommand } from './commands/revokeTransferCommand.js';
import { registerRequestVariablesCommand } from './commands/requestVariablesCommand.js';
import { registerAiSecretRequestCommand } from './commands/aiSecretRequestCommand.js';
import { registerLoginCommand } from './commands/loginCommand.js';
import { registerLogoutCommand } from './commands/logoutCommand.js';
import { registerSettingsCommand } from './commands/settingsCommand.js';

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  // 1. Initialize core services
  const auditService = new AuditService();
  context.subscriptions.push(auditService);

  const vaultService = new ExtensionVaultService(context, auditService);
  await vaultService.initialize();

  const discoveryService = new EnvDiscoveryService();
  context.subscriptions.push(discoveryService);

  // Read relay server URL from configuration
  const relayUrl =
    vscode.workspace.getConfiguration('envshare').get<string>('relayServerUrl') ||
    'http://127.0.0.1:8000';
  const relayClient = new TransferRelayClient({ baseUrl: relayUrl });

  // Initialize persistent ECDH P-256 identity keypair
  const identityService = new IdentityService(context);
  await identityService.initialize();

  // Initialize authentication service (session + OTP)
  const authService = new AuthService(context, relayClient, identityService);
  await authService.initialize();

  // Initialize transfer service
  const transferService = new ExtensionTransferService(
    relayClient,
    identityService,
    vaultService,
    discoveryService,
    auditService
  );

  // Scan workspace for initial .env discovery
  await discoveryService.scanWorkspace();

  // 2. Register UI Tree Views
  const envTreeProvider = new EnvFilesTreeDataProvider(discoveryService);
  const vaultTreeProvider = new VaultTreeDataProvider(vaultService);
  const requestsTreeProvider = new RequestsTreeDataProvider(transferService, authService);

  context.subscriptions.push(
    vscode.window.registerTreeDataProvider('envshare.envFilesView', envTreeProvider),
    vscode.window.registerTreeDataProvider('envshare.vaultView', vaultTreeProvider),
    vscode.window.registerTreeDataProvider('envshare.requestsView', requestsTreeProvider)
  );

  // 3. Register Status Bar Item for Account Status
  const statusBarItem = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Right,
    100
  );
  context.subscriptions.push(statusBarItem);

  const updateStatusBar = () => {
    const user = authService.getCurrentUser();
    if (user) {
      statusBarItem.text = `$(lock) EnvShare: ${user.name}`;
      statusBarItem.tooltip = `Logged in as ${user.email} (✓ Verified)\nClick to open Settings`;
      statusBarItem.command = 'envshare.settings';
    } else {
      statusBarItem.text = `$(lock) EnvShare: Connect`;
      statusBarItem.tooltip = `Not logged in. Click to connect your account.`;
      statusBarItem.command = 'envshare.login';
    }
    statusBarItem.show();
  };

  authService.onDidChangeAuth(() => updateStatusBar());
  updateStatusBar();

  // 4. Register Commands
  context.subscriptions.push(
    registerLoginCommand(context, authService),
    registerLogoutCommand(authService),
    registerSettingsCommand(context, authService, identityService),
    registerSelectVariablesCommand(context, discoveryService, vaultService, auditService),
    registerViewVaultCommand(vaultService, auditService),
    registerShareVariablesCommand(transferService, vaultService, discoveryService, authService),
    registerReceiveTransferCommand(transferService),
    registerMyTransfersCommand(transferService),
    registerRevokeTransferCommand(transferService),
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
    metadata: {
      extensionVersion: '0.2.1',
      identity: authService.getCurrentUser()?.userId || identityService.getIdentity()?.userId || 'unknown'
    }
  });
}

export function deactivate(): void {
  // Cleanup if needed
}
