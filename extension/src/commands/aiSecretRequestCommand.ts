import * as vscode from 'vscode';
import * as fs from 'fs';
import { AuditService } from '../services/auditService.js';
import { ExtensionVaultService } from '../services/vaultService.js';
import { EnvDiscoveryService } from '../services/envDiscoveryService.js';

export function registerAiSecretRequestCommand(
  vaultService: ExtensionVaultService,
  discoveryService: EnvDiscoveryService,
  auditService: AuditService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.aiSecretRequest', async () => {
    // Phase 1 Interactive Simulation of AI Agent Request
    const agentName = 'AI Coding Agent (Simulated)';
    const requestedKey = await vscode.window.showInputBox({
      prompt: '[Simulated AI Request] Enter the environment variable key requested by the AI:',
      value: 'OPENAI_API_KEY'
    });

    if (!requestedKey) {
      return;
    }

    const reason = 'Required for executing unit tests and local language model synthesis.';

    // Explicit Human-in-the-loop Approval Dialog
    auditService.logEvent('ai_request.received', 'ai_request', requestedKey, {
      actorId: 'ai-agent-sim',
      actorType: 'ai_agent',
      metadata: { key: requestedKey, reason }
    });

    const choice = await vscode.window.showWarningMessage(
      `🤖 AI Secret Request: "${agentName}" requests access to variable "${requestedKey}".\nReason: "${reason}".\nDo you authorize adding this variable to your local .env?`,
      { modal: true },
      'Approve & Inject from Local Vault',
      'Provide Value Manually',
      'Deny'
    );

    if (choice === 'Approve & Inject from Local Vault') {
      const vaultedValue = await vaultService.getSecret(requestedKey);

      if (vaultedValue === undefined) {
        vscode.window.showErrorMessage(
          `Variable "${requestedKey}" was not found in your Local Encrypted Vault. Save it to your vault first or enter it manually.`
        );
        auditService.logEvent('ai_request.rejected', 'ai_request', requestedKey, {
          actorId: 'current_user',
          status: 'failure',
          metadata: { reason: 'not_in_vault' }
        });
        return;
      }

      // Inject into workspace .env
      const workspaceFolders = vscode.workspace.workspaceFolders;
      if (workspaceFolders && workspaceFolders.length > 0) {
        const envUri = vscode.Uri.joinPath(workspaceFolders[0].uri, '.env');
        const appendLine = `\n# Injected with developer approval for ${agentName}\n${requestedKey}=${vaultedValue}\n`;

        if (fs.existsSync(envUri.fsPath)) {
          await fs.promises.appendFile(envUri.fsPath, appendLine, 'utf8');
        } else {
          await fs.promises.writeFile(envUri.fsPath, appendLine.trimStart(), 'utf8');
        }

        auditService.logEvent('ai_request.approved', 'ai_request', requestedKey, {
          actorId: 'current_user',
          status: 'success',
          metadata: { injectedInto: '.env' }
        });

        vscode.window.showInformationMessage(
          `✅ EnvShare: Successfully injected "${requestedKey}" into .env after explicit developer authorization.`
        );

        await discoveryService.scanWorkspace();
      }
    } else if (choice === 'Provide Value Manually') {
      const manualVal = await vscode.window.showInputBox({
        prompt: `Enter value for ${requestedKey}:`,
        password: true
      });

      if (manualVal) {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (workspaceFolders && workspaceFolders.length > 0) {
          const envUri = vscode.Uri.joinPath(workspaceFolders[0].uri, '.env');
          const appendLine = `\n# Injected manually with developer approval for ${agentName}\n${requestedKey}=${manualVal}\n`;

          if (fs.existsSync(envUri.fsPath)) {
            await fs.promises.appendFile(envUri.fsPath, appendLine, 'utf8');
          } else {
            await fs.promises.writeFile(envUri.fsPath, appendLine.trimStart(), 'utf8');
          }

          auditService.logEvent('ai_request.approved', 'ai_request', requestedKey, {
            actorId: 'current_user',
            status: 'success',
            metadata: { method: 'manual_input' }
          });

          vscode.window.showInformationMessage(`✅ Injected "${requestedKey}" into .env.`);
          await discoveryService.scanWorkspace();
        }
      }
    } else {
      auditService.logEvent('ai_request.rejected', 'ai_request', requestedKey, {
        actorId: 'current_user',
        status: 'denied',
        metadata: { reason: 'user_denied' }
      });
      vscode.window.showInformationMessage(`🚫 AI request for "${requestedKey}" denied.`);
    }
  });
}
