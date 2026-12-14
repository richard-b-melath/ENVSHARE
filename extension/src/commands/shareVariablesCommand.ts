import * as vscode from 'vscode';
import {
  TransferVariable,
  RecipientTrustStore,
  computePublicKeyFingerprint
} from '@envshare/shared';
import { ExtensionTransferService } from '../services/transferService.js';
import { ExtensionVaultService } from '../services/vaultService.js';
import { EnvDiscoveryService } from '../services/envDiscoveryService.js';
import { AuthService } from '../services/authService.js';

export function registerShareVariablesCommand(
  transferService: ExtensionTransferService,
  vaultService: ExtensionVaultService,
  discoveryService: EnvDiscoveryService,
  authService?: AuthService,
  context?: vscode.ExtensionContext
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.shareVariables', async () => {
    // Check authentication
    if (authService && !authService.isAuthenticated()) {
      const choice = await vscode.window.showInformationMessage(
        'You need to connect your verified EnvShare account to share variables online.',
        'Log In with Email',
        'Cancel'
      );
      if (choice === 'Log In with Email') {
        vscode.commands.executeCommand('envshare.login');
      }
      return;
    }

    // 1. Gather all candidate variables from Vault and .env files
    const vaultedSecrets = await vaultService.listSecrets();
    const discoveredFiles = discoveryService.getFiles();

    const candidates: Map<string, { key: string; value?: string; comment?: string; source: string }> = new Map();

    for (const s of vaultedSecrets) {
      candidates.set(s.key, {
        key: s.key,
        comment: s.comment,
        source: 'Local Vault'
      });
    }

    for (const f of discoveredFiles) {
      for (const v of f.parseResult.variables) {
        if (!candidates.has(v.key)) {
          candidates.set(v.key, {
            key: v.key,
            value: v.value,
            comment: v.comment,
            source: f.fileName
          });
        }
      }
    }

    if (candidates.size === 0) {
      vscode.window.showInformationMessage(
        'No environment variables found to share. Add variables to your local .env or vault first.'
      );
      return;
    }

    // 2. Select variables
    const quickPickItems = Array.from(candidates.values()).map(c => ({
      label: `$(key) ${c.key}`,
      description: `[${c.source}] ${c.comment || ''}`,
      picked: false,
      varKey: c.key
    }));

    const selected = await vscode.window.showQuickPick(quickPickItems, {
      canPickMany: true,
      placeHolder: 'Select variables to include in the encrypted transfer package...',
      title: 'EnvShare: Step 1 of 4 - Select Variables to Share'
    });

    if (!selected || selected.length === 0) {
      return;
    }

    // 3. Obtain secret values for all selected keys
    const variablesToShare: TransferVariable[] = [];
    for (const item of selected) {
      let secretVal = await vaultService.getSecret(item.varKey);
      if (secretVal === undefined) {
        // Try finding in discovered files
        for (const f of discoveredFiles) {
          const found = f.parseResult.variables.find(v => v.key === item.varKey);
          if (found && found.value !== undefined) {
            secretVal = found.value;
            break;
          }
        }
      }

      if (secretVal === undefined) {
        // Prompt manually if value not loaded
        const inputVal = await vscode.window.showInputBox({
          prompt: `Enter secret value for "${item.varKey}":`,
          password: true
        });
        if (!inputVal) {
          vscode.window.showWarningMessage(`Skipped "${item.varKey}" (no value provided).`);
          continue;
        }
        secretVal = inputVal;
      }

      const cand = candidates.get(item.varKey);
      variablesToShare.push({
        key: item.varKey,
        value: secretVal,
        comment: cand?.comment
      });
    }

    if (variablesToShare.length === 0) {
      return;
    }

    // 4. Recipient identifier (Search or direct input)
    let recipient = '';
    const recipientInput = await vscode.window.showInputBox({
      prompt: 'Step 2 of 4: Enter recipient email address or user ID:',
      placeHolder: 'colleague@company.com',
      validateInput: (val: string) => (val && val.trim().length > 0 ? null : 'Recipient cannot be empty')
    });

    if (!recipientInput) {
      return;
    }
    recipient = recipientInput.trim();

    // Try finding user on relay to confirm encryption key exists
    let passphrase: string | undefined;
    let recipientKeyPem: string | undefined;
    let recipientFingerprint: string | undefined;
    try {
      const relayClient = transferService.getRelayClient();
      let keyFound = false;

      const pubKey = await relayClient.getPublicKey(recipient);
      if (pubKey?.publicKeyPem) {
        keyFound = true;
        recipientKeyPem = pubKey.publicKeyPem;
        recipientFingerprint =
          pubKey.fingerprint || computePublicKeyFingerprint(pubKey.publicKeyPem);
        recipient = pubKey.userId || recipient;
      } else {
        const searchResults = await relayClient.searchUsers(recipient);
        const match = searchResults.find(
          u => u.userId === recipient || u.email.toLowerCase() === recipient.toLowerCase()
        );
        if (match?.encryptionPublicKey) {
          keyFound = true;
          recipient = match.userId; // Use canonical user ID
          recipientKeyPem = match.encryptionPublicKey;
          recipientFingerprint =
            match.encryptionKeyFingerprint ||
            computePublicKeyFingerprint(match.encryptionPublicKey);
        }
      }

      if (!keyFound) {
        const fallback = await vscode.window.showWarningMessage(
          `Recipient "${recipient}" has not registered a public key on the relay yet. Would you like to encrypt with a secret passphrase instead?`,
          'Use Passphrase Encryption',
          'Cancel'
        );
        if (fallback !== 'Use Passphrase Encryption') {
          return;
        }

        passphrase = await vscode.window.showInputBox({
          prompt: 'Enter a secure passphrase for encrypting this transfer:',
          password: true,
          validateInput: (v: string) => (v && v.length >= 12 ? null : 'Passphrase must be at least 12 characters')
        });
        if (!passphrase) {
          return;
        }
      } else if (recipientKeyPem && recipientFingerprint && context) {
        const trustStore = new RecipientTrustStore({
          get: async key => context.secrets.get(key),
          store: async (key, value) => {
            await context.secrets.store(key, value);
          },
          delete: async key => {
            await context.secrets.delete(key);
          }
        });

        const trustResult = await trustStore.inspect(recipient, recipientFingerprint);
        if (trustResult.status === 'first-use') {
          const confirmed = await vscode.window.showWarningMessage(
            `First-time recipient key for "${recipient}".\nFingerprint: ${recipientFingerprint}\nVerify this fingerprint through a trusted channel before encrypting.`,
            { modal: true },
            'Trust and Continue',
            'Cancel'
          );
          if (confirmed !== 'Trust and Continue') {
            return;
          }
          await trustStore.trust(recipient, recipientFingerprint);
        } else if (trustResult.status === 'changed') {
          const confirmed = await vscode.window.showWarningMessage(
            `Recipient key changed for "${recipient}".\nPrevious fingerprint: ${trustResult.previousFingerprint}\nNew fingerprint: ${trustResult.fingerprint}\nDo not continue unless you verified the new key through a trusted channel.`,
            { modal: true },
            'Accept New Key',
            'Cancel'
          );
          if (confirmed !== 'Accept New Key') {
            return;
          }
          await trustStore.trust(recipient, recipientFingerprint);
        }
      }
    } catch {
      // Offline fallback to passphrase
      passphrase = await vscode.window.showInputBox({
        prompt: 'Enter a secure passphrase for encrypting this transfer:',
        password: true,
        validateInput: (v: string) => (v && v.length >= 12 ? null : 'Passphrase must be at least 12 characters')
      });
      if (!passphrase) {
        return;
      }
    }

    // 5. Expiration duration
    const expiryChoice = await vscode.window.showQuickPick(
      [
        { label: '1 Hour', seconds: 3600 },
        { label: '24 Hours (Default)', seconds: 86400 },
        { label: '7 Days', seconds: 604800 },
        { label: '15 Minutes (High Security)', seconds: 900 }
      ],
      {
        title: 'Step 3 of 4: Select Transfer Expiration',
        placeHolder: 'How long should this transfer remain active before auto-expiring?'
      }
    );

    if (!expiryChoice) {
      return;
    }

    // 6. One-time consumption flag
    const oneTimeChoice = await vscode.window.showQuickPick(
      [
        { label: '$(lock) One-Time Consumable (Recommended)', isOneTime: true, description: 'Ciphertext cannot be replayed after first recipient retrieval' },
        { label: '$(sync) Multi-Use Transfer', isOneTime: false, description: 'Can be downloaded until expiration' }
      ],
      { title: 'Step 4 of 4: One-Time Consumption Policy' }
    );

    const isOneTime = oneTimeChoice ? oneTimeChoice.isOneTime : true;

    // 7. Perform local E2EE encryption & upload
    let pkg;
    try {
      pkg = await vscode.window.withProgress(
        {
          location: vscode.ProgressLocation.Notification,
          title: 'EnvShare: Encrypting and uploading zero-knowledge transfer package...'
        },
        async () => {
          return await transferService.createTransfer({
            variables: variablesToShare,
            recipientId: recipient,
            projectName: vscode.workspace.name,
            durationSeconds: expiryChoice.seconds,
            isOneTime,
            passphrase,
            recipientPublicKeyPem: recipientKeyPem
          });
        }
      );
    } catch (err: any) {
      vscode.window.showErrorMessage(`Failed to create transfer: ${err?.message || err}`);
      return;
    }

    if (pkg) {
      const action = await vscode.window.showInformationMessage(
        `🔒 Secure Transfer Created! (${variablesToShare.length} variables encrypted for ${recipient}). Transfer ID: ${pkg.id}`,
        'Copy Transfer ID',
        'View My Transfers'
      );

      if (action === 'Copy Transfer ID') {
        await vscode.env.clipboard.writeText(pkg.id);
        vscode.window.showInformationMessage(`Copied transfer ID "${pkg.id}" to clipboard.`);
      } else if (action === 'View My Transfers') {
        vscode.commands.executeCommand('envshare.myTransfers');
      }

      vscode.commands.executeCommand('envshare.refresh');
    }
  });
}
