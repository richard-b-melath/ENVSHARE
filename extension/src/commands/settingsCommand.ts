import * as vscode from 'vscode';
import { AuthService } from '../services/authService.js';
import { IdentityService } from '../services/identityService.js';
import { SettingsWebview } from '../ui/settingsWebview.js';

export function registerSettingsCommand(
  context: vscode.ExtensionContext,
  authService: AuthService,
  identityService: IdentityService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.settings', async () => {
    SettingsWebview.show(context, authService, identityService);
  });
}
