import * as vscode from 'vscode';
import { AuditService } from '../services/auditService.js';

export function registerRequestVariablesCommand(auditService: AuditService): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.requestVariables', async () => {
    const targetUser = await vscode.window.showInputBox({
      prompt: 'Who are you requesting environment variables from? (Email or User ID)',
      placeHolder: 'lead-dev@company.com'
    });

    if (!targetUser) {
      return;
    }

    const requestedKeysInput = await vscode.window.showInputBox({
      prompt: 'Enter comma-separated variable keys you are requesting (e.g. STRIPE_KEY, DATABASE_URL)',
      placeHolder: 'STRIPE_API_KEY, AWS_REGION'
    });

    if (!requestedKeysInput) {
      return;
    }

    const reason = await vscode.window.showInputBox({
      prompt: 'Reason / context for requesting these variables',
      placeHolder: 'Setting up local staging payments environment'
    });

    const keys = requestedKeysInput
      .split(',')
      .map((k: string) => k.trim())
      .filter((k: string) => k.length > 0);

    auditService.logEvent('access_request.created', 'access_request', 'placeholder-req-id', {
      metadata: {
        targetUser,
        requestedKeys: keys.join(','),
        hasReason: Boolean(reason),
        phase: 'phase-1-placeholder'
      }
    });

    await vscode.window.showInformationMessage(
      `📬 [EnvShare Phase 1 Scaffold] Variable access request created for ${targetUser} for keys: [${keys.join(', ')}].\n\nPeer notifications and explicit approval flow will be activated in Phase 2.`
    );
  });
}
