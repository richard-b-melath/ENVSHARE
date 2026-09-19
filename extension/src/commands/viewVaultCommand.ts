import * as vscode from 'vscode';
import { ExtensionVaultService } from '../services/vaultService.js';
import { AuditService } from '../services/auditService.js';

export function registerViewVaultCommand(
  vaultService: ExtensionVaultService,
  auditService: AuditService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.viewVault', async () => {
    const secrets = await vaultService.listSecrets();

    if (secrets.length === 0) {
      vscode.window.showInformationMessage(
        'Your EnvShare Local Vault is currently empty. Use "EnvShare: Select Environment Variables" to save secrets to your vault.'
      );
      return;
    }

    const items: (vscode.QuickPickItem & { keyName: string })[] = secrets.map(s => ({
      label: `$(shield) ${s.key}`,
      description: `v${s.version} • ${s.comment || 'No comment'}`,
      detail: `Fingerprint: ${s.fingerprint || 'N/A'} | Size: ${s.sizeBytes || 0}B | Updated: ${new Date(s.updatedAt).toLocaleDateString()}`,
      keyName: s.key
    }));

    const picked = await vscode.window.showQuickPick(items, {
      placeHolder: 'Select a vaulted secret to view metadata or manage...',
      title: `EnvShare Local Vault (${secrets.length} Secrets)`
    });

    if (picked) {
      const action = await vscode.window.showQuickPick(
        [
          { label: '$(copy) Copy Variable Key Name', action: 'copyKey' },
          { label: '$(info) View Non-Sensitive Metadata', action: 'viewMeta' },
          { label: '$(trash) Delete from Vault', action: 'delete' }
        ],
        { title: `Action for ${picked.keyName}` }
      );

      if (action?.action === 'copyKey') {
        await vscode.env.clipboard.writeText(picked.keyName);
        vscode.window.showInformationMessage(`Copied "${picked.keyName}" to clipboard.`);
      } else if (action?.action === 'viewMeta') {
        const meta = secrets.find(s => s.key === picked.keyName);
        if (meta) {
          auditService.logEvent('secret.viewed_metadata', 'secret', meta.key, {
            metadata: { version: meta.version }
          });
          vscode.window.showInformationMessage(
            `Secret "${meta.key}": Version ${meta.version}, Fingerprint: ${meta.fingerprint}, Comment: "${meta.comment || 'none'}"`
          );
        }
      } else if (action?.action === 'delete') {
        const confirm = await vscode.window.showWarningMessage(
          `Are you sure you want to delete "${picked.keyName}" from your Local Vault?`,
          { modal: true },
          'Delete'
        );
        if (confirm === 'Delete') {
          await vaultService.deleteSecret(picked.keyName);
          vscode.window.showInformationMessage(`Deleted "${picked.keyName}" from Local Vault.`);
          vscode.commands.executeCommand('envshare.refresh');
        }
      }
    }
  });
}
