import * as vscode from 'vscode';
import { AuthService } from '../services/authService.js';
import { IdentityService } from '../services/identityService.js';

export class SettingsWebview {
  public static currentPanel: SettingsWebview | undefined;
  private readonly panel: vscode.WebviewPanel;
  private readonly authService: AuthService;
  private readonly identityService: IdentityService;
  private disposables: vscode.Disposable[] = [];

  private constructor(
    panel: vscode.WebviewPanel,
    authService: AuthService,
    identityService: IdentityService
  ) {
    this.panel = panel;
    this.authService = authService;
    this.identityService = identityService;

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);
    this.panel.webview.onDidReceiveMessage(
      async message => {
        switch (message.command) {
          case 'logout':
            await this.handleLogout();
            break;
          case 'login':
            this.panel.dispose();
            vscode.commands.executeCommand('envshare.login');
            break;
          case 'copyFingerprint':
            if (message.fingerprint) {
              await vscode.env.clipboard.writeText(message.fingerprint);
              vscode.window.showInformationMessage('Encryption key fingerprint copied to clipboard.');
            }
            break;
        }
      },
      null,
      this.disposables
    );

    this.authService.onDidChangeAuth(() => {
      this.render();
    }, null, this.disposables);

    this.render();
  }

  public static show(
    _context: vscode.ExtensionContext,
    authService: AuthService,
    identityService: IdentityService
  ): SettingsWebview {
    const column = vscode.window.activeTextEditor
      ? vscode.window.activeTextEditor.viewColumn
      : undefined;

    if (SettingsWebview.currentPanel) {
      SettingsWebview.currentPanel.panel.reveal(column);
      return SettingsWebview.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      'envshareSettings',
      'EnvShare: Account & Cryptographic Identity',
      column || vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true
      }
    );

    SettingsWebview.currentPanel = new SettingsWebview(
      panel,
      authService,
      identityService
    );
    return SettingsWebview.currentPanel;
  }

  private async handleLogout(): Promise<void> {
    const confirm = await vscode.window.showWarningMessage(
      'Are you sure you want to log out of your EnvShare account?',
      { modal: true },
      'Log Out'
    );

    if (confirm === 'Log Out') {
      await this.authService.logout();
      vscode.window.showInformationMessage('You have been logged out of EnvShare.');
      this.panel.dispose();
    }
  }

  private async render(): Promise<void> {
    const user = this.authService.getCurrentUser();
    const identity = this.identityService.getIdentity();
    const relayUrl = vscode.workspace.getConfiguration('envshare').get<string>('serverUrl') || 'http://127.0.0.1:8000';
    const isRelayHealthy = await this.authService.getRelayClient().healthCheck();

    this.panel.webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>EnvShare Settings</title>
  <style>
    :root {
      --bg: var(--vscode-editor-background, #1e1e2e);
      --fg: var(--vscode-foreground, #cdd6f4);
      --card-bg: var(--vscode-sideBar-background, #181825);
      --border: var(--vscode-widget-border, #313244);
      --primary: var(--vscode-button-background, #89b4fa);
      --primary-fg: var(--vscode-button-foreground, #11111b);
      --primary-hover: var(--vscode-button-hoverBackground, #b4befe);
      --error-bg: rgba(243, 139, 168, 0.15);
      --error-fg: #f38ba8;
      --success-bg: rgba(166, 227, 161, 0.15);
      --success-fg: #a6e3a1;
      --font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: var(--bg);
      color: var(--fg);
      font-family: var(--font-family);
      padding: 32px 24px;
      max-width: 680px;
      margin: 0 auto;
    }

    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 24px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
    }

    h1 {
      font-size: 20px;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .card {
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px;
      margin-bottom: 20px;
      box-shadow: 0 4px 16px rgba(0, 0, 0, 0.2);
    }

    .card-title {
      font-size: 14px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      margin-bottom: 14px;
      color: var(--vscode-descriptionForeground, #bac2de);
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .prop-row {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding: 10px 0;
      border-bottom: 1px solid rgba(255, 255, 255, 0.05);
      font-size: 13px;
    }

    .prop-row:last-child {
      border-bottom: none;
    }

    .prop-label {
      color: var(--vscode-descriptionForeground, #a6adc8);
    }

    .prop-val {
      font-weight: 600;
      font-family: 'Courier New', Courier, monospace;
    }

    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 12px;
      font-size: 11px;
      font-weight: 600;
    }

    .badge-success {
      background: var(--success-bg);
      color: var(--success-fg);
      border: 1px solid var(--success-fg);
    }

    .badge-danger {
      background: var(--error-bg);
      color: var(--error-fg);
      border: 1px solid var(--error-fg);
    }

    .btn {
      padding: 8px 14px;
      border-radius: 6px;
      border: none;
      background: var(--primary);
      color: var(--primary-fg);
      font-size: 13px;
      font-weight: 600;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 6px;
      transition: background 0.2s;
    }

    .btn:hover {
      background: var(--primary-hover);
    }

    .btn-danger {
      background: rgba(243, 139, 168, 0.2);
      color: #f38ba8;
      border: 1px solid #f38ba8;
    }

    .btn-danger:hover {
      background: #f38ba8;
      color: #11111b;
    }

    .btn-secondary {
      background: rgba(255, 255, 255, 0.08);
      color: var(--fg);
      border: 1px solid var(--border);
    }

    .btn-secondary:hover {
      background: rgba(255, 255, 255, 0.15);
    }
  </style>
</head>
<body>
  <div class="header">
    <h1><span>🔒</span> EnvShare Settings</h1>
    ${
      user
        ? `<button id="logoutBtn" class="btn btn-danger">Log Out</button>`
        : `<button id="loginBtn" class="btn">Log In</button>`
    }
  </div>

  ${
    user
      ? `
    <!-- Authenticated Account Profile -->
    <div class="card">
      <div class="card-title">👤 Authenticated Account</div>
      <div class="prop-row">
        <span class="prop-label">Full Name</span>
        <span class="prop-val">${user.name}</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Email</span>
        <span class="prop-val">
          ${user.email} <span class="badge badge-success">✓ Verified</span>
        </span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Account User ID</span>
        <span class="prop-val">${user.userId}</span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Account Created</span>
        <span class="prop-val">${new Date(user.createdAt).toLocaleDateString()}</span>
      </div>
    </div>
  `
      : `
    <!-- Unauthenticated Callout -->
    <div class="card" style="text-align: center; padding: 32px;">
      <h3 style="margin-bottom: 8px;">You are not currently logged in</h3>
      <p style="font-size: 13px; color: var(--vscode-descriptionForeground); margin-bottom: 20px;">
        Log in with your verified email to send and receive zero-knowledge encrypted environment variables.
      </p>
      <button id="loginCardBtn" class="btn">Connect Your Account</button>
    </div>
  `
  }

  <!-- Cryptographic Identity -->
  <div class="card">
    <div class="card-title">🔑 Cryptographic Identity (Local & E2EE)</div>
    <div class="prop-row">
      <span class="prop-label">Algorithm & Curve</span>
      <span class="prop-val">ECDH NIST P-256 (AES-256-GCM)</span>
    </div>
    <div class="prop-row">
      <span class="prop-label">Private Key Storage</span>
      <span class="prop-val">VS Code SecretStorage (Local Only)</span>
    </div>
    <div class="prop-row">
      <span class="prop-label">Key Fingerprint</span>
      <span class="prop-val" style="font-size: 11px;">${identity?.fingerprint || 'Not Generated'}</span>
    </div>
    <div style="margin-top: 14px; text-align: right;">
      <button id="copyFingerprintBtn" class="btn btn-secondary" data-fp="${identity?.fingerprint || ''}">
        Copy Fingerprint
      </button>
    </div>
  </div>

  <!-- Relay Server Details -->
  <div class="card">
    <div class="card-title">🌐 Transfer Relay Service</div>
    <div class="prop-row">
      <span class="prop-label">Relay URL</span>
      <span class="prop-val">${relayUrl}</span>
    </div>
    <div class="prop-row">
      <span class="prop-label">Service Status</span>
      <span class="prop-val">
        ${
          isRelayHealthy
            ? '<span class="badge badge-success">● Connected (Zero-Knowledge)</span>'
            : '<span class="badge badge-danger">● Unreachable</span>'
        }
      </span>
    </div>
  </div>

  <script>
    const vscode = acquireVsCodeApi();

    const logoutBtn = document.getElementById('logoutBtn');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', () => {
        vscode.postMessage({ command: 'logout' });
      });
    }

    const loginBtn = document.getElementById('loginBtn');
    if (loginBtn) {
      loginBtn.addEventListener('click', () => {
        vscode.postMessage({ command: 'login' });
      });
    }

    const loginCardBtn = document.getElementById('loginCardBtn');
    if (loginCardBtn) {
      loginCardBtn.addEventListener('click', () => {
        vscode.postMessage({ command: 'login' });
      });
    }

    const copyFingerprintBtn = document.getElementById('copyFingerprintBtn');
    if (copyFingerprintBtn) {
      copyFingerprintBtn.addEventListener('click', () => {
        const fp = copyFingerprintBtn.getAttribute('data-fp');
        vscode.postMessage({ command: 'copyFingerprint', fingerprint: fp });
      });
    }
  </script>
</body>
</html>`;
  }

  public dispose(): void {
    SettingsWebview.currentPanel = undefined;
    this.panel.dispose();
    while (this.disposables.length) {
      const d = this.disposables.pop();
      if (d) {
        d.dispose();
      }
    }
  }
}
