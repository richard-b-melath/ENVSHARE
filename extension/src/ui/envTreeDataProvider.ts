import * as vscode from 'vscode';
import { EnvironmentVariable, SecretMetadata } from '@envshare/shared';
import { EnvDiscoveryService, DiscoveredEnvFile } from '../services/envDiscoveryService.js';
import { ExtensionVaultService } from '../services/vaultService.js';

export type TreeItemType = 'file' | 'envVar' | 'vaultSecret' | 'request' | 'empty';

export class EnvTreeItem extends vscode.TreeItem {
  constructor(
    public override readonly label: string,
    public readonly itemType: TreeItemType,
    public override readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly data?: {
      file?: DiscoveredEnvFile;
      envVar?: EnvironmentVariable;
      vaultMeta?: SecretMetadata;
    }
  ) {
    super(label, collapsibleState);
    this.contextValue = itemType;

    if (itemType === 'file') {
      this.iconPath = new vscode.ThemeIcon('file-code');
      const count = data?.file?.parseResult.variables.length || 0;
      this.description = `${count} variable${count === 1 ? '' : 's'}`;
      this.tooltip = `Path: ${data?.file?.relativePath}`;
    } else if (itemType === 'envVar' && data?.envVar) {
      const v = data.envVar;
      this.iconPath = v.isSensitive ? new vscode.ThemeIcon('key') : new vscode.ThemeIcon('symbol-variable');
      this.description = v.comment ? `[${v.comment}] ••••••••` : '••••••••';
      this.tooltip = new vscode.MarkdownString(
        `**${v.key}**\n\n` +
          `• Sensitive: ${v.isSensitive ? 'Yes' : 'No'}\n` +
          `• Comment: ${v.comment || 'None'}\n` +
          `• Source: ${v.sourceFile || 'Workspace'}\n\n` +
          `*(Plaintext value hidden for security)*`
      );
    } else if (itemType === 'vaultSecret' && data?.vaultMeta) {
      const m = data.vaultMeta;
      this.iconPath = new vscode.ThemeIcon('shield');
      this.description = `v${m.version} | ${m.comment || 'Encrypted'}`;
      this.tooltip = new vscode.MarkdownString(
        `**Vault Secret: ${m.key}**\n\n` +
          `• Version: ${m.version}\n` +
          `• Fingerprint: \`${m.fingerprint || 'N/A'}\`\n` +
          `• Size: ${m.sizeBytes || 0} bytes\n` +
          `• Updated: ${new Date(m.updatedAt).toLocaleString()}\n\n` +
          `*(Stored in local encrypted vault)*`
      );
    } else if (itemType === 'empty') {
      this.iconPath = new vscode.ThemeIcon('info');
    }
  }
}

/**
 * TreeDataProvider for Workspace .env Files.
 */
export class EnvFilesTreeDataProvider implements vscode.TreeDataProvider<EnvTreeItem> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<EnvTreeItem | undefined | null | void>();
  public readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  constructor(private readonly discoveryService: EnvDiscoveryService) {
    this.discoveryService.onDidChange(() => this.refresh());
  }

  public refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  public getTreeItem(element: EnvTreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(element?: EnvTreeItem): Promise<EnvTreeItem[]> {
    if (!element) {
      // Root: list discovered .env files
      const files = this.discoveryService.getFiles();
      if (files.length === 0) {
        return [
          new EnvTreeItem('No .env files found in workspace', 'empty', vscode.TreeItemCollapsibleState.None)
        ];
      }

      return files.map(
        (file: DiscoveredEnvFile) =>
          new EnvTreeItem(
            file.relativePath,
            'file',
            vscode.TreeItemCollapsibleState.Expanded,
            { file }
          )
      );
    }

    if (element.itemType === 'file' && element.data?.file) {
      const vars = element.data.file.parseResult.variables;
      if (vars.length === 0) {
        return [new EnvTreeItem('(No variables in file)', 'empty', vscode.TreeItemCollapsibleState.None)];
      }

      return vars.map(
        (v: EnvironmentVariable) =>
          new EnvTreeItem(
            v.key,
            'envVar',
            vscode.TreeItemCollapsibleState.None,
            { envVar: v }
          )
      );
    }

    return [];
  }
}

/**
 * TreeDataProvider for Local Encrypted Vault.
 */
export class VaultTreeDataProvider implements vscode.TreeDataProvider<EnvTreeItem> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<EnvTreeItem | undefined | null | void>();
  public readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  constructor(private readonly vaultService: ExtensionVaultService) {}

  public refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  public getTreeItem(element: EnvTreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(element?: EnvTreeItem): Promise<EnvTreeItem[]> {
    if (element) {
      return [];
    }

    const secrets = await this.vaultService.listSecrets();
    if (secrets.length === 0) {
      return [
        new EnvTreeItem('Local Vault is empty', 'empty', vscode.TreeItemCollapsibleState.None)
      ];
    }

    return secrets.map(
      (meta: SecretMetadata) =>
        new EnvTreeItem(
          meta.key,
          'vaultSecret',
          vscode.TreeItemCollapsibleState.None,
          { vaultMeta: meta }
        )
    );
  }
}

/**
 * TreeDataProvider for Inbound/Outbound and AI Requests.
 */
export class RequestsTreeDataProvider implements vscode.TreeDataProvider<EnvTreeItem> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<EnvTreeItem | undefined | null | void>();
  public readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  public refresh(): void {
    this._onDidChangeTreeData.fire();
  }

  public getTreeItem(element: EnvTreeItem): vscode.TreeItem {
    return element;
  }

  public async getChildren(element?: EnvTreeItem): Promise<EnvTreeItem[]> {
    if (element) {
      return [];
    }

    return [
      new EnvTreeItem(
        'AI Agent Requests (0 pending)',
        'empty',
        vscode.TreeItemCollapsibleState.None
      ),
      new EnvTreeItem(
        'Peer Variable Shares (0 pending)',
        'empty',
        vscode.TreeItemCollapsibleState.None
      )
    ];
  }
}
