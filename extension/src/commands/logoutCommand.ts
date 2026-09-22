import * as vscode from 'vscode';
import { AuthService } from '../services/authService.js';

export function registerLogoutCommand(authService: AuthService): vscode.Disposable {
  return vscode.commands.registerCommand('envshare.logout', async () => {
    if (!authService.isAuthenticated()) {
      vscode.window.showInformationMessage('You are not currently logged in to EnvShare.');
      return;
    }

    const confirm = await vscode.window.showWarningMessage(
      'Are you sure you want to log out of your EnvShare account?',
      { modal: true },
      'Log Out'
    );

    if (confirm === 'Log Out') {
      await authService.logout();
      vscode.window.showInformationMessage('Successfully logged out of EnvShare.');
    }
  });
}
