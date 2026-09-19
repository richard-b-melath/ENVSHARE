import * as vscode from 'vscode';
import { AuditService } from '../services/auditService.js';
import { ExtensionVaultService } from '../services/vaultService.js';

export function registerShareVariablesCommand(
  vaultService: ExtensionVaultService,
  auditService: AuditService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.shareVariables', async () => {
    const secrets = await vaultService.listSecrets();

    if (secrets.length === 0) {
      vscode.window.showInformationMessage(
        'No variables found in Local Vault. Please add variables first using "EnvShare: Select Environment Variables".'
      );
      return;
    }

    const quickPickItems = secrets.map(s => ({
      label: s.key,
      description: s.comment,
      picked: false
    }));

    const selected = await vscode.window.showQuickPick(quickPickItems, {
      canPickMany: true,
      placeHolder: 'Select variables to share securely...',
      title: 'EnvShare: Select Variables to Share'
    });

    if (!selected || selected.length === 0) {
      return;
    }

    const recipient = await vscode.window.showInputBox({
      prompt: 'Enter recipient email or team handle (e.g. dev@company.com or @backend-team)',
      placeHolder: 'colleague@example.com',
      validateInput: (val: string) => (val && val.trim().length > 0 ? null : 'Recipient cannot be empty')
    });

    if (!recipient) {
      return;
    }

    const selectedKeys = selected.map((s: { label: string }) => s.label);

    auditService.logEvent('share.created', 'share', 'placeholder-share-id', {
      metadata: {
        recipient,
        variableCount: selectedKeys.length,
        variables: selectedKeys.join(','),
        phase: 'phase-1-placeholder'
      }
    });

    await vscode.window.showInformationMessage(
      `🔒 [EnvShare Phase 1 Scaffold] Share bundle prepared for ${recipient} with ${selectedKeys.length} variables (${selectedKeys.join(', ')}).\n\nEnd-to-End Encrypted Relay and Recipient Public-Key verification will be activated in Phase 2.`
    );
  });
}
