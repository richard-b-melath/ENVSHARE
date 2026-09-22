import * as vscode from 'vscode';
import { ExtensionTransferService } from '../services/transferService.js';

export function registerMyTransfersCommand(
  transferService: ExtensionTransferService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.myTransfers', async () => {
    try {
      const inbound = await transferService.listInboundTransfers();
      const outbound = await transferService.listOutboundTransfers();

      if (inbound.length === 0 && outbound.length === 0) {
        vscode.window.showInformationMessage(
          'No active inbound or outbound transfers found. Use "EnvShare: Share Variables" to create one.'
        );
        return;
      }

      const items: (vscode.QuickPickItem & { transferId: string; type: 'inbound' | 'outbound' })[] = [];

      for (const t of inbound) {
        items.push({
          label: `$(cloud-download) Inbound: from ${t.senderId} [${t.status.toUpperCase()}]`,
          description: `${t.variableCount} vars • Expires: ${new Date(t.expiresAt).toLocaleTimeString()}`,
          detail: `ID: ${t.id} | Keys: ${t.variableNames.join(', ')}`,
          transferId: t.id,
          type: 'inbound'
        });
      }

      for (const t of outbound) {
        items.push({
          label: `$(cloud-upload) Outbound: to ${t.recipientId} [${t.status.toUpperCase()}]`,
          description: `${t.variableCount} vars • Expires: ${new Date(t.expiresAt).toLocaleTimeString()}`,
          detail: `ID: ${t.id} | Keys: ${t.variableNames.join(', ')}`,
          transferId: t.id,
          type: 'outbound'
        });
      }

      const picked = await vscode.window.showQuickPick(items, {
        placeHolder: 'Select a transfer to view options...',
        title: 'EnvShare: My Transfers'
      });

      if (picked) {
        const actionOptions = [
          { label: '$(copy) Copy Transfer ID', action: 'copyId' }
        ];

        if (picked.type === 'inbound') {
          actionOptions.unshift({ label: '$(cloud-download) Open & Receive Transfer', action: 'receive' });
        } else if (picked.type === 'outbound') {
          actionOptions.push({ label: '$(trash) Revoke Transfer', action: 'revoke' });
        }

        const action = await vscode.window.showQuickPick(actionOptions, {
          title: `Action for Transfer ${picked.transferId}`
        });

        if (action?.action === 'copyId') {
          await vscode.env.clipboard.writeText(picked.transferId);
          vscode.window.showInformationMessage(`Copied "${picked.transferId}" to clipboard.`);
        } else if (action?.action === 'receive') {
          vscode.commands.executeCommand('envshare.receiveTransfer', picked.transferId);
        } else if (action?.action === 'revoke') {
          await transferService.revokeTransfer(picked.transferId);
          vscode.window.showInformationMessage(`Revoked transfer "${picked.transferId}".`);
          vscode.commands.executeCommand('envshare.refresh');
        }
      }
    } catch (err: any) {
      vscode.window.showErrorMessage(`Failed to load transfers: ${err.message}`);
    }
  });
}
