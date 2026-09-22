import * as vscode from 'vscode';
import { EnvironmentVariable, SecretMetadata, TransferPackage, AuthUser } from '@envshare/shared';
import { EnvDiscoveryService, DiscoveredEnvFile } from '../services/envDiscoveryService.js';
import { ExtensionVaultService } from '../services/vaultService.js';
import { ExtensionTransferService } from '../services/transferService.js';
import { AuthService } from '../services/authService.js';

export type TreeItemType = 'file' | 'envVar' | 'vaultSecret' | 'transfer' | 'request' | 'account' | 'empty';

export class EnvTreeItem extends vscode.TreeItem {
  constructor(
    public override readonly label: string,
    public readonly itemType: TreeItemType,
    public override readonly collapsibleState: vscode.TreeItemCollapsibleState,
    public readonly data?: {
      file?: DiscoveredEnvFile;
      envVar?: EnvironmentVariable;
      vaultMeta?: SecretMetadata;
      transfer?: TransferPackage;
      user?: AuthUser | null;
    }
  ) {
    super(label, collapsibleState);
    this.contextValue = itemType;

    if (itemType === 'account') {
      const u = data?.user;
      if (u) {
        this.iconPath = new vscode.ThemeIcon('account');
        this.description = `${u.email} (✓ Verified)`;
        this.tooltip = `Account: ${u.name} <${u.email}>\nUser ID: ${u.userId}\nClick to open EnvShare Settings`;
        this.command = {
          command: 'envshare.settings',
          title: 'EnvShare Settings'
        };
      } else {
        this.iconPath = new vscode.ThemeIcon('unverified');
        this.description = 'Click to log in';
        this.tooltip = 'Connect your verified EnvShare account to send and receive encrypted variables.';
        this.command = {
          command: 'envshare.login',
          title: 'Log In to EnvShare'
        };
      }
    } else if (itemType === 'file') {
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
    } else if (itemType === 'transfer' && data?.transfer) {
      const t = data.transfer;
      const isPending = t.status === 'pending';
      this.iconPath = isPending ? new vscode.ThemeIcon('cloud-download') : new vscode.ThemeIcon('check');
      this.description = `[${t.status.toUpperCase()}] ${t.variableCount} vars`;
      this.tooltip = `From: ${t.senderId}\nKeys: ${t.variableNames.join(', ')}\nExpires: ${new Date(t.expiresAt).toLocaleTimeString()}`;
      if (isPending) {
        this.command = {
          command: 'envshare.receiveTransfer',
          title: 'Receive Transfer',
          arguments: [t.id]
        };
      }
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
 * TreeDataProvider for Inbound/Outbound Transfers, Account Status, and AI Requests.
 */
export class RequestsTreeDataProvider implements vscode.TreeDataProvider<EnvTreeItem> {
  private readonly _onDidChangeTreeData = new vscode.EventEmitter<EnvTreeItem | undefined | null | void>();
  public readonly onDidChangeTreeData = this._onDidChangeTreeData.event;

  constructor(
    private readonly transferService?: ExtensionTransferService,
    private readonly authService?: AuthService
  ) {
    if (this.authService) {
      this.authService.onDidChangeAuth(() => this.refresh());
    }
  }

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

    const items: EnvTreeItem[] = [];

    // Account status header
    if (this.authService) {
      const user = this.authService.getCurrentUser();
      if (user) {
        items.push(
          new EnvTreeItem(
            `Account: ${user.name}`,
            'account',
            vscode.TreeItemCollapsibleState.None,
            { user }
          )
        );
      } else {
        items.push(
          new EnvTreeItem(
            'Account: Not Connected',
            'account',
            vscode.TreeItemCollapsibleState.None,
            { user: null }
          )
        );
      }
    }

    if (this.transferService) {
      try {
        const inbound = await this.transferService.listInboundTransfers();
        const pendingInbound = inbound.filter(t => t.status === 'pending');

        if (pendingInbound.length > 0) {
          for (const t of pendingInbound) {
            items.push(
              new EnvTreeItem(
                `Inbound: ${t.senderId}`,
                'transfer',
                vscode.TreeItemCollapsibleState.None,
                { transfer: t }
              )
            );
          }
        } else {
          items.push(
            new EnvTreeItem(
              'No pending inbound transfers',
              'empty',
              vscode.TreeItemCollapsibleState.None
            )
          );
        }
      } catch {
        items.push(
          new EnvTreeItem(
            'Peer Variable Shares (0 pending)',
            'empty',
            vscode.TreeItemCollapsibleState.None
          )
        );
      }
    } else {
      items.push(
        new EnvTreeItem(
          'Peer Variable Shares (0 pending)',
          'empty',
          vscode.TreeItemCollapsibleState.None
        )
      );
    }

    items.push(
      new EnvTreeItem(
        'AI Agent Requests (0 pending)',
        'empty',
        vscode.TreeItemCollapsibleState.None
      )
    );

    return items;
  }
}
