import * as vscode from 'vscode';
import { EnvironmentVariable } from '@envshare/shared';
import { EnvDiscoveryService, DiscoveredEnvFile } from '../services/envDiscoveryService.js';
import { ExtensionVaultService } from '../services/vaultService.js';
import { AuditService } from '../services/auditService.js';

export class VariableSelectorWebview {
  public static currentPanel?: VariableSelectorWebview;
  private readonly panel: vscode.WebviewPanel;
  private readonly discoveryService: EnvDiscoveryService;
  private readonly vaultService: ExtensionVaultService;
  private readonly auditService: AuditService;
  private selectedFileIndex = 0;
  private selectedVars: Map<string, { comment?: string; isSelected: boolean }> = new Map();

  private constructor(
    panel: vscode.WebviewPanel,
    discoveryService: EnvDiscoveryService,
    vaultService: ExtensionVaultService,
    auditService: AuditService
  ) {
    this.panel = panel;
    this.discoveryService = discoveryService;
    this.vaultService = vaultService;
    this.auditService = auditService;

    this.updateWebviewContent();

    this.panel.onDidDispose(() => {
      VariableSelectorWebview.currentPanel = undefined;
    });

    this.panel.webview.onDidReceiveMessage((message: { type: string; index?: number; key?: string; isSelected?: boolean; comment?: string }) =>
      this.handleMessage(message)
    );
  }

  public static render(
    discoveryService: EnvDiscoveryService,
    vaultService: ExtensionVaultService,
    auditService: AuditService
  ): VariableSelectorWebview {
    if (VariableSelectorWebview.currentPanel) {
      VariableSelectorWebview.currentPanel.panel.reveal(vscode.ViewColumn.One);
      VariableSelectorWebview.currentPanel.updateWebviewContent();
      return VariableSelectorWebview.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      'envshareVariableSelector',
      'EnvShare: Select Variables',
      vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true
      }
    );

    VariableSelectorWebview.currentPanel = new VariableSelectorWebview(
      panel,
      discoveryService,
      vaultService,
      auditService
    );
    return VariableSelectorWebview.currentPanel;
  }

  private async handleMessage(message: { type: string; index?: number; key?: string; isSelected?: boolean; comment?: string }): Promise<void> {
    switch (message.type) {
      case 'fileChanged': {
        this.selectedFileIndex = message.index ?? 0;
        this.selectedVars.clear();
        this.updateWebviewContent();
        break;
      }

      case 'toggleVar': {
        const { key, isSelected, comment } = message;
        if (key) {
          this.selectedVars.set(key, { isSelected: Boolean(isSelected), comment });
          this.updateWebviewContent();
        }
        break;
      }

      case 'updateComment': {
        const { key, comment } = message;
        if (key) {
          const current = this.selectedVars.get(key) || { isSelected: true };
          current.comment = comment;
          this.selectedVars.set(key, current);
          this.updateWebviewContent();
        }
        break;
      }

      case 'selectAll': {
        const files = this.discoveryService.getFiles();
        const currentFile = files[this.selectedFileIndex];
        if (currentFile) {
          for (const v of currentFile.parseResult.variables) {
            this.selectedVars.set(v.key, { isSelected: true, comment: v.comment });
          }
        }
        this.updateWebviewContent();
        break;
      }

      case 'deselectAll': {
        this.selectedVars.clear();
        this.updateWebviewContent();
        break;
      }

      case 'saveToVault': {
        await this.handleSaveToVault();
        break;
      }

      case 'prepareShare': {
        await this.handlePrepareShare();
        break;
      }
    }
  }

  private async handleSaveToVault(): Promise<void> {
    const files = this.discoveryService.getFiles();
    const currentFile = files[this.selectedFileIndex];
    if (!currentFile) {
      vscode.window.showErrorMessage('No file selected.');
      return;
    }

    const selectedKeys = Array.from(this.selectedVars.entries())
      .filter(([_, state]) => state.isSelected)
      .map(([k]) => k);

    if (selectedKeys.length === 0) {
      vscode.window.showWarningMessage('No environment variables selected.');
      return;
    }

    try {
      let savedCount = 0;
      for (const key of selectedKeys) {
        const v = currentFile.parseResult.variables.find(item => item.key === key);
        const state = this.selectedVars.get(key);
        if (v && v.value !== undefined) {
          await this.vaultService.setSecret(v.key, v.value, {
            comment: state?.comment || v.comment,
            projectId: vscode.workspace.name
          });
          savedCount++;
        }
      }

      this.auditService.logEvent('secret.created', 'secret', 'batch', {
        metadata: { count: savedCount, file: currentFile.relativePath }
      });

      vscode.window.showInformationMessage(
        `EnvShare: Successfully encrypted and saved ${savedCount} variable${savedCount === 1 ? '' : 's'} to your Local Vault.`
      );

      vscode.commands.executeCommand('envshare.refresh');
    } catch (err: any) {
      if (err?.message?.includes('No authenticated user session')) {
        const choice = await vscode.window.showInformationMessage(
          'You need to log in to save secrets to your personal encrypted vault.',
          'Log In'
        );
        if (choice === 'Log In') {
          vscode.commands.executeCommand('envshare.login');
        }
      } else {
        vscode.window.showErrorMessage(`Failed to save to vault: ${err?.message || err}`);
      }
    }
  }

  private async handlePrepareShare(): Promise<void> {
    const selectedKeys = Array.from(this.selectedVars.entries())
      .filter(([_, state]) => state.isSelected)
      .map(([k]) => k);

    if (selectedKeys.length === 0) {
      vscode.window.showWarningMessage('Please select at least one variable to share.');
      return;
    }

    vscode.window.showInformationMessage(
      `[Phase 1 Demo] Prepared share bundle with ${selectedKeys.length} variables (${selectedKeys.join(', ')}). Online encrypted peer sharing will be activated in Phase 2.`
    );
  }

  private updateWebviewContent(): void {
    const files = this.discoveryService.getFiles();
    this.panel.webview.html = this.getHtmlForWebview(files);
  }

  private getHtmlForWebview(files: DiscoveredEnvFile[]): string {
    const currentFile = files[this.selectedFileIndex];
    const variables = currentFile ? currentFile.parseResult.variables : [];

    const fileOptionsHtml = files
      .map(
        (f, idx) =>
          `<option value="${idx}" ${idx === this.selectedFileIndex ? 'selected' : ''}>${f.relativePath} (${f.parseResult.variables.length} vars)</option>`
      )
      .join('');

    const selectedVariablesList: { key: string; comment?: string }[] = [];

    const variableRowsHtml = variables
      .map((v: EnvironmentVariable) => {
        const state = this.selectedVars.get(v.key);
        const isChecked = state ? state.isSelected : false;
        const currentComment = state?.comment !== undefined ? state.comment : v.comment || '';

        if (isChecked) {
          selectedVariablesList.push({ key: v.key, comment: currentComment });
        }

        return `
        <tr class="var-row ${isChecked ? 'selected' : ''}">
          <td class="checkbox-col">
            <input type="checkbox" id="chk-${v.key}" ${isChecked ? 'checked' : ''} 
              onchange="toggleVariable('${v.key}', this.checked, document.getElementById('cmt-${v.key}').value)" />
          </td>
          <td class="key-col">
            <label for="chk-${v.key}">
              <strong>${v.key}</strong>
              ${v.isSensitive ? '<span class="badge badge-sensitive">SECRET</span>' : '<span class="badge">CONFIG</span>'}
            </label>
          </td>
          <td class="comment-col">
            <input type="text" id="cmt-${v.key}" class="comment-input" placeholder="Add context or notes..." 
              value="${escapeHtml(currentComment)}" 
              oninput="updateComment('${v.key}', this.value)" />
          </td>
          <td class="mask-col">
            <span class="masked-value">••••••••</span>
          </td>
        </tr>
      `;
      })
      .join('');

    const previewListHtml =
      selectedVariablesList.length > 0
        ? selectedVariablesList
            .map(
              (item: { key: string; comment?: string }) => `
        <div class="preview-item">
          <div class="preview-header">
            <span class="preview-key">${escapeHtml(item.key)}</span>
            <span class="preview-mask">••••••••</span>
          </div>
          ${item.comment ? `<div class="preview-comment">${escapeHtml(item.comment)}</div>` : ''}
        </div>
      `
            )
            .join('')
        : '<div class="preview-empty">No variables currently selected. Check variables on the left to include them.</div>';

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>EnvShare: Select Variables</title>
  <style>
    :root {
      --bg-color: var(--vscode-editor-background, #1e1e1e);
      --fg-color: var(--vscode-editor-foreground, #d4d4d4);
      --card-bg: var(--vscode-sideBar-background, #252526);
      --border-color: var(--vscode-widget-border, #3c3c3c);
      --accent-color: var(--vscode-button-background, #0e639c);
      --accent-fg: var(--vscode-button-foreground, #ffffff);
      --badge-bg: var(--vscode-badge-background, #4d4d4d);
      --badge-fg: var(--vscode-badge-foreground, #ffffff);
      --font-family: var(--vscode-font-family, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif);
    }
    body {
      background-color: var(--bg-color);
      color: var(--fg-color);
      font-family: var(--font-family);
      margin: 0;
      padding: 20px;
    }
    .header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 20px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border-color);
    }
    .title {
      font-size: 1.4rem;
      font-weight: 600;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .security-banner {
      background: rgba(14, 99, 156, 0.15);
      border-left: 4px solid var(--accent-color);
      padding: 10px 14px;
      margin-bottom: 20px;
      border-radius: 4px;
      font-size: 0.88rem;
    }
    .layout {
      display: grid;
      grid-template-columns: 1fr 340px;
      gap: 20px;
    }
    .card {
      background: var(--card-bg);
      border: 1px solid var(--border-color);
      border-radius: 6px;
      padding: 16px;
    }
    .toolbar {
      display: flex;
      gap: 10px;
      align-items: center;
      margin-bottom: 12px;
    }
    select, input[type="text"] {
      background: var(--vscode-input-background, #3c3c3c);
      color: var(--vscode-input-foreground, #cccccc);
      border: 1px solid var(--border-color);
      padding: 6px 10px;
      border-radius: 4px;
      font-family: inherit;
    }
    select {
      flex: 1;
    }
    .btn {
      background: var(--accent-color);
      color: var(--accent-fg);
      border: none;
      padding: 7px 14px;
      border-radius: 4px;
      cursor: pointer;
      font-weight: 500;
      font-size: 0.88rem;
    }
    .btn:hover {
      opacity: 0.9;
    }
    .btn-secondary {
      background: transparent;
      border: 1px solid var(--border-color);
      color: var(--fg-color);
    }
    table {
      width: 100%;
      border-collapse: collapse;
    }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border-color);
    }
    th {
      font-size: 0.8rem;
      text-transform: uppercase;
      opacity: 0.7;
    }
    .checkbox-col { width: 32px; }
    .key-col { width: 220px; }
    .mask-col { width: 100px; }
    .badge {
      display: inline-block;
      padding: 2px 6px;
      border-radius: 3px;
      font-size: 0.7rem;
      background: var(--badge-bg);
      color: var(--badge-fg);
      margin-left: 6px;
    }
    .badge-sensitive {
      background: #c7254e;
      color: #fff;
    }
    .comment-input {
      width: 95%;
    }
    .masked-value {
      letter-spacing: 2px;
      font-family: monospace;
      opacity: 0.6;
    }
    .preview-panel h3 {
      margin-top: 0;
      font-size: 1.1rem;
      margin-bottom: 8px;
    }
    .preview-item {
      background: rgba(255, 255, 255, 0.03);
      border: 1px solid var(--border-color);
      border-radius: 4px;
      padding: 8px 10px;
      margin-bottom: 8px;
    }
    .preview-header {
      display: flex;
      justify-content: space-between;
      font-weight: 600;
      font-size: 0.9rem;
    }
    .preview-key {
      color: #75beff;
    }
    .preview-comment {
      font-size: 0.8rem;
      opacity: 0.8;
      margin-top: 4px;
    }
    .preview-empty {
      opacity: 0.6;
      font-style: italic;
      font-size: 0.88rem;
      padding: 20px 0;
      text-align: center;
    }
    .actions {
      display: flex;
      flex-direction: column;
      gap: 10px;
      margin-top: 16px;
    }
  </style>
</head>
<body>
  <div class="header">
    <div class="title">
      <span>🔒 EnvShare</span>
      <span style="font-size: 0.9rem; opacity: 0.7; font-weight: normal;">• Selective Variable Sharing</span>
    </div>
  </div>

  <div class="security-banner">
    <strong>🛡️ Zero-Knowledge Preview:</strong> Raw secret values are masked and never transmitted or logged. Only variable keys and non-sensitive comments are visible.
  </div>

  <div class="layout">
    <div class="card">
      <div class="toolbar">
        <label for="file-select">Source File:</label>
        <select id="file-select" onchange="changeFile(this.value)">
          ${fileOptionsHtml || '<option>No .env files found</option>'}
        </select>
        <button class="btn btn-secondary" onclick="selectAll()">Select All</button>
        <button class="btn btn-secondary" onclick="deselectAll()">Deselect All</button>
      </div>

      <table>
        <thead>
          <tr>
            <th class="checkbox-col"></th>
            <th class="key-col">Variable</th>
            <th class="comment-col">Context / Comment</th>
            <th class="mask-col">Value</th>
          </tr>
        </thead>
        <tbody>
          ${variableRowsHtml || '<tr><td colspan="4" style="text-align:center; padding: 20px; opacity:0.6;">No variables found in this file</td></tr>'}
        </tbody>
      </table>
    </div>

    <div class="card preview-panel">
      <h3>Selected Bundle (${selectedVariablesList.length})</h3>
      <div class="preview-list">
        ${previewListHtml}
      </div>

      <div class="actions">
        <button class="btn" onclick="saveToVault()">💾 Save to Local Vault</button>
        <button class="btn btn-secondary" onclick="prepareShare()">🤝 Prepare Share Bundle (Phase 2)</button>
      </div>
    </div>
  </div>

  <script>
    const vscode = acquireVsCodeApi();

    function changeFile(index) {
      vscode.postMessage({ type: 'fileChanged', index: parseInt(index, 10) });
    }

    function toggleVariable(key, isSelected, comment) {
      vscode.postMessage({ type: 'toggleVar', key, isSelected, comment });
    }

    function updateComment(key, comment) {
      vscode.postMessage({ type: 'updateComment', key, comment });
    }

    function selectAll() {
      vscode.postMessage({ type: 'selectAll' });
    }

    function deselectAll() {
      vscode.postMessage({ type: 'deselectAll' });
    }

    function saveToVault() {
      vscode.postMessage({ type: 'saveToVault' });
    }

    function prepareShare() {
      vscode.postMessage({ type: 'prepareShare' });
    }
  </script>
</body>
</html>`;
  }
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
