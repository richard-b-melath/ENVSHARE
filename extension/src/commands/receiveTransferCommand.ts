import * as vscode from 'vscode';
import { TransferConflictResolution } from '@envshare/shared';
import { ExtensionTransferService } from '../services/transferService.js';
import { ConflictResolverUI } from '../ui/conflictResolver.js';

export function registerReceiveTransferCommand(
  transferService: ExtensionTransferService
): vscode.Disposable {
  return vscode.commands.registerCommand(
    'envshare.receiveTransfer',
    async (providedTransferId?: string) => {
      let transferId = providedTransferId;

      if (!transferId) {
        transferId = await vscode.window.showInputBox({
          prompt: 'Enter the Transfer ID or link shared with you:',
          placeHolder: 'e.g. 550e8400-e29b-41d4-a716-446655440000',
          validateInput: (v: string) => (v && v.trim().length > 0 ? null : 'Transfer ID cannot be empty')
        });
      }

      if (!transferId) {
        return;
      }
      transferId = transferId.trim();

      try {
        let fetchResult;
        try {
          fetchResult = await transferService.fetchAndDecryptTransfer(transferId);
        } catch (decryptErr: any) {
          if (decryptErr.message.includes('Passphrase required')) {
            const passphrase = await vscode.window.showInputBox({
              prompt: 'Enter the secret passphrase to decrypt this transfer:',
              password: true
            });
            if (!passphrase) {
              return;
            }
            fetchResult = await transferService.fetchAndDecryptTransfer(transferId, passphrase);
          } else {
            throw decryptErr;
          }
        }

        const { transfer, payload, conflicts } = fetchResult;

        // 1. Resolve conflicts if any
        const resolutions: TransferConflictResolution[] = [];
        const conflictKeys = new Set(conflicts.map(c => c.key));

        for (const conflict of conflicts) {
          const res = await ConflictResolverUI.resolveConflict(conflict);
          resolutions.push(res);
        }

        // Add non-conflicting variables with default overwrite/add action
        for (const v of payload.variables || []) {
          if (!conflictKeys.has(v.key)) {
            resolutions.push({
              key: v.key,
              incomingValue: v.value,
              incomingComment: v.comment,
              action: 'overwrite'
            });
          }
        }

        const activeCount = resolutions.filter(r => r.action !== 'skip').length;
        const expiryFormatted = new Date(payload.expiresAt).toLocaleTimeString();

        // 2. Acceptance Dialog
        const choice = await vscode.window.showInformationMessage(
          `📬 Inbound Transfer from "${payload.senderId}" (${activeCount} variables). Expiration: ${expiryFormatted}.\nDo you want to accept and import these variables?`,
          { modal: true },
          'Accept & Save to Local Vault',
          'Accept, Save to Vault & Sync to .env',
          'Reject Transfer'
        );

        if (choice === 'Accept & Save to Local Vault') {
          await transferService.applyAcceptedVariables(transfer, payload, resolutions, false);
          vscode.window.showInformationMessage(
            `✅ Successfully imported ${activeCount} variables into your Local Encrypted Vault.`
          );
          vscode.commands.executeCommand('envshare.refresh');
        } else if (choice === 'Accept, Save to Vault & Sync to .env') {
          await transferService.applyAcceptedVariables(transfer, payload, resolutions, true);
          vscode.window.showInformationMessage(
            `✅ Successfully imported ${activeCount} variables into Local Vault and updated .env.`
          );
          vscode.commands.executeCommand('envshare.refresh');
        } else if (choice === 'Reject Transfer') {
          const reason = await vscode.window.showInputBox({
            prompt: 'Optional reason for rejection:'
          });
          await transferService.rejectTransfer(transfer.id, reason);
          vscode.window.showInformationMessage(`🚫 Rejected transfer ${transfer.id}.`);
          vscode.commands.executeCommand('envshare.refresh');
        }
      } catch (err: any) {
        vscode.window.showErrorMessage(`Failed to receive transfer: ${err.message}`);
      }
    }
  );
}
