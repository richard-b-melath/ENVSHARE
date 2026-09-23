import * as vscode from 'vscode';
import { ExtensionVaultService } from '../services/vaultService.js';
import { VaultTreeDataProvider, EnvTreeItem } from '../ui/envTreeDataProvider.js';
import { AuditService } from '../services/auditService.js';

export function registerVaultEyeAndDetailsCommands(
  vaultService: ExtensionVaultService,
  vaultTreeProvider: VaultTreeDataProvider,
  auditService: AuditService
): vscode.Disposable[] {
  function extractKey(target?: EnvTreeItem | string): string | undefined {
    if (typeof target === 'string') {
      return target;
    }
    if (target?.data?.vaultMeta?.key) {
      return target.data.vaultMeta.key;
    }
    return undefined;
  }

  // 1. Show secret (Eye action)
  const showCmd = vscode.commands.registerCommand(
    'envshare.showVaultSecret',
    async (target?: EnvTreeItem | string) => {
      const key = extractKey(target);
      if (key) {
        vaultTreeProvider.showSecret(key);
      }
    }
  );

  // 2. Hide secret (Eye-closed action)
  const hideCmd = vscode.commands.registerCommand(
    'envshare.hideVaultSecret',
    async (target?: EnvTreeItem | string) => {
      const key = extractKey(target);
      if (key) {
        vaultTreeProvider.hideSecret(key);
      }
    }
  );

  // 3. Copy secret value (Explicit user action, never logs value)
  const copyCmd = vscode.commands.registerCommand(
    'envshare.copyVaultSecret',
    async (target?: EnvTreeItem | string) => {
      let key = extractKey(target);

      if (!key) {
        const secrets = await vaultService.listSecrets();
        if (secrets.length === 0) {
          vscode.window.showInformationMessage('Local Vault is empty.');
          return;
        }
        const picked = await vscode.window.showQuickPick(
          secrets.map(s => ({
            label: `$(shield) ${s.key}`,
            description: `v${s.version} • ${s.comment || 'No comment'}`,
            key: s.key
          })),
          { title: 'Copy Secret Value', placeHolder: 'Select a secret to copy...' }
        );
        if (!picked) {
          return;
        }
        key = picked.key;
      }

      try {
        const val = await vaultService.getSecret(key);
        if (val !== undefined) {
          await vscode.env.clipboard.writeText(val);
          vscode.window.showInformationMessage(`Copied secret value for "${key}" to clipboard.`);
        } else {
          vscode.window.showErrorMessage(`Secret "${key}" not found in active vault.`);
        }
      } catch (err: any) {
        vscode.window.showErrorMessage(`Failed to copy secret: ${err?.message || err}`);
      }
    }
  );

  // 4. View Vault Secret Details Interaction
  const detailsCmd = vscode.commands.registerCommand(
    'envshare.viewVaultSecretDetails',
    async (target?: EnvTreeItem | string) => {
      let key = extractKey(target);

      const secrets = await vaultService.listSecrets();
      if (secrets.length === 0) {
        vscode.window.showInformationMessage(
          'Your EnvShare Local Vault is currently empty. Use "EnvShare: Select Environment Variables" to save secrets to your vault.'
        );
        return;
      }

      let meta = secrets.find(s => s.key === key);
      if (!meta) {
        const items = secrets.map(s => ({
          label: `$(shield) ${s.key}`,
          description: `v${s.version} • ${s.comment || 'No comment'}`,
          detail: `Fingerprint: ${s.fingerprint || 'N/A'} | Updated: ${new Date(s.updatedAt).toLocaleDateString()}`,
          meta: s
        }));
        const picked = await vscode.window.showQuickPick(items, {
          title: 'EnvShare Local Vault: Select Secret',
          placeHolder: 'Select a secret to view details or manage...'
        });
        if (!picked) {
          return;
        }
        meta = picked.meta;
      }

      auditService.logEvent('secret.viewed_metadata', 'secret', meta.key, {
        metadata: { version: meta.version }
      });

      const isRevealed = vaultTreeProvider.isRevealed(meta.key);
      let secretValue: string | undefined = undefined;
      if (isRevealed) {
        try {
          secretValue = await vaultService.getSecret(meta.key);
        } catch {
          secretValue = undefined;
        }
      }

      const displayValue = isRevealed && secretValue !== undefined ? secretValue : '••••••••';

      const detailOptions: (vscode.QuickPickItem & { action: string })[] = [
        {
          label: isRevealed ? '$(eye-closed) Hide Secret Value' : '$(eye) Reveal Secret Value',
          description: `Current display: ${displayValue}`,
          action: 'toggleReveal'
        },
        {
          label: '$(copy) Copy Secret Value to Clipboard',
          description: 'Securely copy plaintext value to clipboard (not logged)',
          action: 'copySecret'
        },
        {
          label: '$(symbol-key) Copy Variable Key Name',
          description: meta.key,
          action: 'copyKey'
        },
        {
          label: '$(info) View Non-Sensitive Metadata',
          description: `Version: ${meta.version} • Size: ${meta.sizeBytes || 0} bytes • Fingerprint: ${meta.fingerprint || 'N/A'}`,
          detail: `Comment: "${meta.comment || 'None'}" • Project: "${meta.projectId || 'Default'}" • Updated: ${new Date(meta.updatedAt).toLocaleString()}`,
          action: 'viewSummary'
        },
        {
          label: '$(trash) Delete from Vault',
          description: `Permanently remove "${meta.key}" from active vault`,
          action: 'delete'
        }
      ];

      const action = await vscode.window.showQuickPick(detailOptions, {
        title: `Vault Secret Details: ${meta.key}`,
        placeHolder: `Value: ${displayValue}`
      });

      if (!action) {
        return;
      }

      switch (action.action) {
        case 'toggleReveal':
          await vaultTreeProvider.toggleReveal(meta.key);
          // Re-open details dialog to reflect the new reveal/hide state
          vscode.commands.executeCommand('envshare.viewVaultSecretDetails', meta.key);
          break;

        case 'copySecret':
          try {
            const val = await vaultService.getSecret(meta.key);
            if (val !== undefined) {
              await vscode.env.clipboard.writeText(val);
              vscode.window.showInformationMessage(`Copied secret value for "${meta.key}" to clipboard.`);
            }
          } catch (err: any) {
            vscode.window.showErrorMessage(`Failed to copy secret: ${err?.message || err}`);
          }
          break;

        case 'copyKey':
          await vscode.env.clipboard.writeText(meta.key);
          vscode.window.showInformationMessage(`Copied variable name "${meta.key}" to clipboard.`);
          break;

        case 'viewSummary':
          vscode.window.showInformationMessage(
            `Secret "${meta.key}" (v${meta.version}): Comment: "${meta.comment || 'none'}", Fingerprint: ${meta.fingerprint || 'N/A'}, Size: ${meta.sizeBytes || 0}B, Updated: ${new Date(meta.updatedAt).toLocaleString()}`
          );
          break;

        case 'delete':
          const confirm = await vscode.window.showWarningMessage(
            `Are you sure you want to delete "${meta.key}" from your Local Vault?`,
            { modal: true },
            'Delete'
          );
          if (confirm === 'Delete') {
            await vaultService.deleteSecret(meta.key);
            vaultTreeProvider.hideSecret(meta.key);
            vscode.window.showInformationMessage(`Deleted "${meta.key}" from Local Vault.`);
            vaultTreeProvider.refresh();
          }
          break;
      }
    }
  );

  return [showCmd, hideCmd, copyCmd, detailsCmd];
}
