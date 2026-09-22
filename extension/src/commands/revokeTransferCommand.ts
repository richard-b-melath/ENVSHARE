import * as vscode from 'vscode';
import { ExtensionTransferService } from '../services/transferService.js';

export function registerRevokeTransferCommand(
  transferService: ExtensionTransferService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.revokeTransfer', async (transferIdParam?: string) => {
    let transferId = transferIdParam;

    if (!transferId) {
      try {
        const outbound = await transferService.listOutboundTransfers();
        const activeOutbound = outbound.filter(t => t.status === 'pending');

        if (activeOutbound.length === 0) {
          vscode.window.showInformationMessage('No active pending outbound transfers to revoke.');
          return;
        }

        const items = activeOutbound.map(t => ({
          label: `$(shield) To: ${t.recipientId} (${t.variableCount} vars)`,
          description: `Expires: ${new Date(t.expiresAt).toLocaleTimeString()}`,
          detail: `ID: ${t.id} | Keys: ${t.variableNames.join(', ')}`,
          transferId: t.id
        }));

        const picked = await vscode.window.showQuickPick(items, {
          placeHolder: 'Select a pending transfer to revoke...',
          title: 'EnvShare: Revoke Outbound Transfer'
        });

        if (!picked) {
          return;
        }
        transferId = picked.transferId;
      } catch (err: any) {
        vscode.window.showErrorMessage(`Failed to fetch outbound transfers: ${err.message}`);
        return;
      }
    }

    const confirm = await vscode.window.showWarningMessage(
      `Are you sure you want to revoke transfer "${transferId}"? The recipient will no longer be able to download or accept it.`,
      { modal: true },
      'Revoke Transfer'
    );

    if (confirm === 'Revoke Transfer') {
      try {
        await transferService.revokeTransfer(transferId);
        vscode.window.showInformationMessage(`✅ Successfully revoked transfer "${transferId}".`);
        vscode.commands.executeCommand('envshare.refresh');
      } catch (err: any) {
        vscode.window.showErrorMessage(`Failed to revoke transfer: ${err.message}`);
      }
    }
  });
}
