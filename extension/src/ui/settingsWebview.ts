import * as vscode from 'vscode';
import { AuthService } from '../services/authService.js';
import { IdentityService } from '../services/identityService.js';

function escapeHtml(str: string): string {
  return (str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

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
          case 'saveName':
            await this.handleSaveName(message.name);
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

  private async handleSaveName(name: string): Promise<void> {
    const trimmed = (name || '').trim();
    if (!trimmed) {
      vscode.window.showErrorMessage('Name cannot be empty.');
      this.panel.webview.postMessage({
        command: 'nameError',
        message: 'Name cannot be empty.'
      });
      return;
    }

    this.panel.webview.postMessage({ command: 'setNameSaving', saving: true });

    try {
      const updated = await this.authService.updateName(trimmed);
      vscode.window.showInformationMessage(`Display name updated to "${updated.name}".`);
      await this.render();
    } catch (err: any) {
      const errorMsg = err?.message || 'Failed to update name.';
      vscode.window.showErrorMessage(`Failed to update name: ${errorMsg}`);
      this.panel.webview.postMessage({
        command: 'nameError',
        message: errorMsg
      });
    } finally {
      this.panel.webview.postMessage({ command: 'setNameSaving', saving: false });
    }
  }

  private async render(): Promise<void> {
    const user = this.authService.getCurrentUser();
    const identity = this.identityService.getIdentity();
    const config = vscode.workspace.getConfiguration('envshare');
    const relayUrl = config.get<string>('backendUrl') || config.get<string>('relayServerUrl') || config.get<string>('serverUrl') || 'http://127.0.0.1:8000';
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
      --input-bg: var(--vscode-input-background, #11111b);
      --input-border: var(--vscode-input-border, #45475a);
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

    .btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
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

    .edit-box {
      padding: 12px 14px;
      background: rgba(0, 0, 0, 0.15);
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-top: 8px;
    }

    .input-field {
      width: 100%;
      padding: 8px 12px;
      border-radius: 6px;
      border: 1px solid var(--input-border);
      background: var(--input-bg);
      color: var(--fg);
      font-size: 13px;
      outline: none;
      margin-top: 6px;
      margin-bottom: 10px;
    }

    .input-field:focus {
      border-color: var(--primary);
      box-shadow: 0 0 0 2px rgba(137, 180, 250, 0.2);
    }

    .hidden {
      display: none !important;
    }

    .name-error {
      color: var(--error-fg);
      font-size: 12px;
      margin-bottom: 8px;
      display: none;
    }

    .spinner {
      border: 2px solid rgba(255, 255, 255, 0.2);
      border-radius: 50%;
      border-top: 2px solid currentColor;
      width: 12px;
      height: 12px;
      animation: spin 0.8s linear infinite;
      display: inline-block;
    }

    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
  </style>
</head>
<body>
  <div class="header">
    <h1>EnvShare Settings</h1>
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
      
      <!-- Name Display Row -->
      <div id="nameDisplayRow" class="prop-row">
        <div>
          <div class="prop-label">Name</div>
          <div id="nameValDisplay" class="prop-val" style="margin-top: 2px;">${escapeHtml(user.name)}</div>
        </div>
        <button id="changeNameBtn" class="btn btn-secondary" style="font-size: 12px; padding: 4px 10px;">Change name</button>
      </div>

      <!-- Name Edit Form (Hidden by default) -->
      <div id="nameEditContainer" class="edit-box hidden">
        <div class="prop-label" style="font-weight: 600; color: var(--fg);">Change your name</div>
        <input type="text" id="nameInput" class="input-field" value="${escapeHtml(user.name)}" placeholder="Enter your name" />
        <div id="nameErrorAlert" class="name-error"></div>
        <div style="display: flex; justify-content: flex-end; gap: 8px;">
          <button id="cancelNameBtn" class="btn btn-secondary" style="font-size: 12px; padding: 5px 12px;">Cancel</button>
          <button id="saveNameBtn" class="btn" style="font-size: 12px; padding: 5px 14px;">
            <span id="saveNameSpinner" class="spinner hidden"></span>
            <span id="saveNameText">Save</span>
          </button>
        </div>
      </div>

      <div class="prop-row">
        <span class="prop-label">Email</span>
        <span class="prop-val">
          ${escapeHtml(user.email)} <span class="badge badge-success">✓ Verified</span>
        </span>
      </div>
      <div class="prop-row">
        <span class="prop-label">Account User ID</span>
        <span class="prop-val">${escapeHtml(user.userId)}</span>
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
      <span class="prop-val" style="font-size: 11px;">${identity?.fingerprint ? escapeHtml(identity.fingerprint) : 'Not Generated'}</span>
    </div>
    <div style="margin-top: 14px; text-align: right;">
      <button id="copyFingerprintBtn" class="btn btn-secondary" data-fp="${identity?.fingerprint ? escapeHtml(identity.fingerprint) : ''}">
        Copy Fingerprint
      </button>
    </div>
  </div>

  <!-- Relay Server Details -->
  <div class="card">
    <div class="card-title">🌐 Transfer Relay Service</div>
    <div class="prop-row">
      <span class="prop-label">Relay URL</span>
      <span class="prop-val">${escapeHtml(relayUrl)}</span>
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

    // Change Name Interactions
    const changeNameBtn = document.getElementById('changeNameBtn');
    const nameEditContainer = document.getElementById('nameEditContainer');
    const nameInput = document.getElementById('nameInput');
    const cancelNameBtn = document.getElementById('cancelNameBtn');
    const saveNameBtn = document.getElementById('saveNameBtn');
    const saveNameSpinner = document.getElementById('saveNameSpinner');
    const saveNameText = document.getElementById('saveNameText');
    const nameErrorAlert = document.getElementById('nameErrorAlert');

    if (changeNameBtn && nameEditContainer && nameInput) {
      changeNameBtn.addEventListener('click', () => {
        nameEditContainer.classList.remove('hidden');
        nameErrorAlert.style.display = 'none';
        nameInput.focus();
        nameInput.select();
      });

      cancelNameBtn.addEventListener('click', () => {
        nameEditContainer.classList.add('hidden');
        nameErrorAlert.style.display = 'none';
      });

      function submitNameChange() {
        const newName = nameInput.value.trim();
        if (!newName) {
          nameErrorAlert.textContent = 'Name cannot be empty.';
          nameErrorAlert.style.display = 'block';
          return;
        }
        nameErrorAlert.style.display = 'none';
        vscode.postMessage({ command: 'saveName', name: newName });
      }

      saveNameBtn.addEventListener('click', submitNameChange);

      nameInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          submitNameChange();
        } else if (e.key === 'Escape') {
          nameEditContainer.classList.add('hidden');
          nameErrorAlert.style.display = 'none';
        }
      });
    }

    window.addEventListener('message', (event) => {
      const msg = event.data;
      switch (msg.command) {
        case 'setNameSaving':
          if (saveNameBtn && saveNameSpinner && saveNameText && nameInput && cancelNameBtn) {
            if (msg.saving) {
              saveNameBtn.disabled = true;
              cancelNameBtn.disabled = true;
              nameInput.disabled = true;
              saveNameSpinner.classList.remove('hidden');
              saveNameText.textContent = 'Saving...';
            } else {
              saveNameBtn.disabled = false;
              cancelNameBtn.disabled = false;
              nameInput.disabled = false;
              saveNameSpinner.classList.add('hidden');
              saveNameText.textContent = 'Save';
            }
          }
          break;
        case 'nameError':
          if (nameErrorAlert) {
            nameErrorAlert.textContent = msg.message || 'Failed to update name.';
            nameErrorAlert.style.display = 'block';
          }
          break;
      }
    });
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

