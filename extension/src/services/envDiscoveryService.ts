import * as vscode from 'vscode';
import * as fs from 'fs';
import { parseEnv, EnvironmentVariable, ParseResult } from '@envshare/shared';

export interface DiscoveredEnvFile {
  uri: vscode.Uri;
  fileName: string;
  relativePath: string;
  parseResult: ParseResult;
  lastModified: number;
}

export class EnvDiscoveryService implements vscode.Disposable {
  private discoveredFiles = new Map<string, DiscoveredEnvFile>();
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  public readonly onDidChange = this.onDidChangeEmitter.event;
  private fileWatcher?: vscode.FileSystemWatcher;

  constructor() {
    this.setupWatcher();
  }

  private setupWatcher(): void {
    // Watch for .env, .env.*, *.env file changes in workspace
    this.fileWatcher = vscode.workspace.createFileSystemWatcher('**/{.env*,.env,*.env}');

    this.fileWatcher.onDidCreate((uri: vscode.Uri) => this.handleFileChange(uri));
    this.fileWatcher.onDidChange((uri: vscode.Uri) => this.handleFileChange(uri));
    this.fileWatcher.onDidDelete((uri: vscode.Uri) => this.handleFileDelete(uri));
  }

  /**
   * Scans all workspace folders for .env files.
   */
  public async scanWorkspace(): Promise<DiscoveredEnvFile[]> {
    this.discoveredFiles.clear();

    const envUris = await vscode.workspace.findFiles(
      '**/{.env*,.env,*.env}',
      '**/{node_modules,dist,out,build,.git}/**'
    );

    for (const uri of envUris) {
      await this.loadFile(uri);
    }

    this.onDidChangeEmitter.fire();
    return this.getFiles();
  }

  private async loadFile(uri: vscode.Uri): Promise<void> {
    try {
      if (!fs.existsSync(uri.fsPath)) {
        return;
      }

      const stat = await fs.promises.stat(uri.fsPath);
      const content = await fs.promises.readFile(uri.fsPath, 'utf8');

      const relativePath = vscode.workspace.asRelativePath(uri);
      const parseResult = parseEnv(content, { sourceFile: relativePath, captureComments: true });

      this.discoveredFiles.set(uri.fsPath, {
        uri,
        fileName: uri.path.split('/').pop() || '.env',
        relativePath,
        parseResult,
        lastModified: stat.mtimeMs
      });
    } catch {
      // Ignore unreadable files gracefully
    }
  }

  private async handleFileChange(uri: vscode.Uri): Promise<void> {
    await this.loadFile(uri);
    this.onDidChangeEmitter.fire();
  }

  private handleFileDelete(uri: vscode.Uri): void {
    this.discoveredFiles.delete(uri.fsPath);
    this.onDidChangeEmitter.fire();
  }

  public getFiles(): DiscoveredEnvFile[] {
    return Array.from(this.discoveredFiles.values());
  }

  public getFileByPath(filePath: string): DiscoveredEnvFile | undefined {
    return this.discoveredFiles.get(filePath);
  }

  public getAllVariables(): EnvironmentVariable[] {
    const all: EnvironmentVariable[] = [];
    for (const file of this.discoveredFiles.values()) {
      all.push(...file.parseResult.variables);
    }
    return all;
  }

  public dispose(): void {
    this.fileWatcher?.dispose();
    this.onDidChangeEmitter.dispose();
  }
}
