import * as vscode from 'vscode';
import { TransferConflictResolution, TransferConflictAction } from '@envshare/shared';

export interface ConflictItem {
  key: string;
  incomingValue: string;
  incomingComment?: string;
  existingValue: string;
  existingComment?: string;
}

export class ConflictResolverUI {
  public static async resolveConflict(item: ConflictItem): Promise<TransferConflictResolution> {
    const maskedExisting = item.existingValue.length > 4
      ? item.existingValue.slice(0, 2) + '*'.repeat(6) + item.existingValue.slice(-2)
      : '******';
    const maskedIncoming = item.incomingValue.length > 4
      ? item.incomingValue.slice(0, 2) + '*'.repeat(6) + item.incomingValue.slice(-2)
      : '******';

    const pick = await vscode.window.showQuickPick(
      [
        {
          label: `$(sync) Overwrite Existing Value`,
          description: `Replace "${maskedExisting}" with incoming "${maskedIncoming}"`,
          action: 'overwrite' as TransferConflictAction
        },
        {
          label: `$(shield) Keep Existing Local Value`,
          description: `Keep "${maskedExisting}" and ignore incoming value`,
          action: 'keep_existing' as TransferConflictAction
        },
        {
          label: `$(edit) Rename Incoming Variable`,
          description: `Import incoming value under a new key name`,
          action: 'rename' as TransferConflictAction
        },
        {
          label: `$(close) Skip Variable`,
          description: `Do not import "${item.key}"`,
          action: 'skip' as TransferConflictAction
        }
      ],
      {
        placeHolder: `Conflict detected for "${item.key}": choose how to resolve`,
        title: `Variable Conflict: ${item.key}`,
        ignoreFocusOut: true
      }
    );

    const action = pick?.action || 'keep_existing';
    let renamedKey: string | undefined;

    if (action === 'rename') {
      const input = await vscode.window.showInputBox({
        prompt: `Enter new key name for incoming variable "${item.key}":`,
        value: `${item.key}_SHARED`,
        validateInput: (val: string) => {
          if (!val || !/^[A-Z_][A-Z0-9_]*$/i.test(val.trim())) {
            return 'Key name must start with a letter/underscore and contain only alphanumeric characters.';
          }
          return null;
        }
      });
      renamedKey = input ? input.trim().toUpperCase() : `${item.key}_SHARED`;
    }

    return {
      key: item.key,
      incomingValue: item.incomingValue,
      incomingComment: item.incomingComment,
      existingValue: item.existingValue,
      existingComment: item.existingComment,
      action,
      renamedKey
    };
  }
}
