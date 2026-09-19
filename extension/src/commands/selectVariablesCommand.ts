import * as vscode from 'vscode';
import { EnvDiscoveryService } from '../services/envDiscoveryService.js';
import { ExtensionVaultService } from '../services/vaultService.js';
import { AuditService } from '../services/auditService.js';
import { VariableSelectorWebview } from '../ui/variableSelectorWebview.js';

export function registerSelectVariablesCommand(
  _context: vscode.ExtensionContext,
  discoveryService: EnvDiscoveryService,
  vaultService: ExtensionVaultService,
  auditService: AuditService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.selectVariables', async () => {
    // Ensure files are up to date
    await discoveryService.scanWorkspace();
    const files = discoveryService.getFiles();

    if (files.length === 0) {
      const createChoice = await vscode.window.showWarningMessage(
        'No .env files detected in current workspace.',
        'Create .env.example'
      );
      if (createChoice === 'Create .env.example') {
        const workspaceFolders = vscode.workspace.workspaceFolders;
        if (workspaceFolders && workspaceFolders.length > 0) {
          const sampleUri = vscode.Uri.joinPath(workspaceFolders[0].uri, '.env');
          await vscode.workspace.fs.writeFile(
            sampleUri,
            Buffer.from(
              '# Application Port\nPORT=3000\n\n# Database connection string\nDATABASE_URL=postgres://localhost:5432/mydb\n\n# Secret API Key\nAPI_SECRET_KEY=sample_secret_key_12345\n'
            )
          );
          await discoveryService.scanWorkspace();
        }
      }
    }

    // Launch Webview UI
    VariableSelectorWebview.render(
      discoveryService,
      vaultService,
      auditService
    );
  });
}
