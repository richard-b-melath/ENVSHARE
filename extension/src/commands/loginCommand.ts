import * as vscode from 'vscode';
import { AuthService } from '../services/authService.js';
import { OnboardingWebview } from '../ui/onboardingWebview.js';

export function registerLoginCommand(
  context: vscode.ExtensionContext,
  authService: AuthService
): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.login', async (prefilledEmail?: string, prefilledName?: string) => {
    OnboardingWebview.show(context, authService, prefilledEmail, prefilledName);
  });
}
