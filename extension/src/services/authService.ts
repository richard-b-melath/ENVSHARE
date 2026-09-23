import * as vscode from 'vscode';
import {
  TransferRelayClient,
  AuthUser,
  AuthSession,
  RequestOtpResponse
} from '@envshare/shared';
import { IdentityService } from './identityService.js';

const SECRET_KEY_AUTH_TOKEN = 'envshare.auth.token';
const SECRET_KEY_AUTH_USER = 'envshare.auth.userJson';

export class AuthService {
  private readonly context: vscode.ExtensionContext;
  private readonly relayClient: TransferRelayClient;
  private readonly identityService: IdentityService;
  private currentUser: AuthUser | null = null;

  private readonly _onDidChangeAuth = new vscode.EventEmitter<AuthUser | null>();
  public readonly onDidChangeAuth = this._onDidChangeAuth.event;

  constructor(
    context: vscode.ExtensionContext,
    relayClient: TransferRelayClient,
    identityService: IdentityService
  ) {
    this.context = context;
    this.relayClient = relayClient;
    this.identityService = identityService;
  }

  public async initialize(): Promise<AuthUser | null> {
    try {
      const storedToken = await this.context.secrets.get(SECRET_KEY_AUTH_TOKEN);
      const storedUserJson = await this.context.secrets.get(SECRET_KEY_AUTH_USER);

      if (storedToken) {
        this.relayClient.setAuthToken(storedToken);

        if (storedUserJson) {
          try {
            this.currentUser = JSON.parse(storedUserJson);
          } catch {
            this.currentUser = null;
          }
        }

        // Verify session against server in background
        try {
          const freshUser = await this.relayClient.getCurrentUser();
          this.currentUser = freshUser;
          await this.context.secrets.store(SECRET_KEY_AUTH_USER, JSON.stringify(freshUser));

          // Ensure local encryption key is registered on server
          await this.syncEncryptionKey();
        } catch (err: any) {
          // If token expired or invalid, clear local auth session
          if (err?.message?.includes('401') || err?.message?.includes('Authentication error')) {
            await this.clearLocalSession();
          }
        }
      }
    } catch {
      this.currentUser = null;
    }

    this._onDidChangeAuth.fire(this.currentUser);
    return this.currentUser;
  }

  public getCurrentUser(): AuthUser | null {
    return this.currentUser;
  }

  public isAuthenticated(): boolean {
    return this.currentUser !== null && !!this.relayClient.getAuthToken();
  }

  public getRelayClient(): TransferRelayClient {
    return this.relayClient;
  }

  public async requestOtp(email: string): Promise<RequestOtpResponse> {
    const trimmed = email.trim().toLowerCase();
    if (!trimmed || !trimmed.includes('@')) {
      throw new Error('Please provide a valid email address.');
    }
    return await this.relayClient.requestOtp(trimmed);
  }

  public async verifyOtp(email: string, otp: string, name?: string): Promise<AuthUser> {
    const session: AuthSession = await this.relayClient.verifyOtp(email, otp, name);
    this.currentUser = session.user;

    // Store JWT securely in VS Code SecretStorage
    await this.context.secrets.store(SECRET_KEY_AUTH_TOKEN, session.accessToken);
    await this.context.secrets.store(SECRET_KEY_AUTH_USER, JSON.stringify(session.user));

    // Ensure persistent local ECDH identity is registered on relay
    const syncedUser = await this.syncEncryptionKey();

    this._onDidChangeAuth.fire(syncedUser);
    return syncedUser;
  }

  public async syncEncryptionKey(): Promise<AuthUser> {
    if (!this.currentUser) {
      throw new Error('No active user session to sync encryption key.');
    }

    const keyPair = await this.identityService.ensureIdentity(this.currentUser.userId);

    // If server already has this exact public key registered, reuse without unnecessary network write
    if (
      this.currentUser.encryptionPublicKey &&
      this.currentUser.encryptionPublicKey.trim() === keyPair.publicKeyPem.trim()
    ) {
      return this.currentUser;
    }

    try {
      const updatedUser = await this.relayClient.registerMyEncryptionKey(
        keyPair.publicKeyPem,
        keyPair.fingerprint
      );
      this.currentUser = updatedUser;
      await this.context.secrets.store(SECRET_KEY_AUTH_USER, JSON.stringify(updatedUser));
      return updatedUser;
    } catch (err: any) {
      console.warn('Could not sync encryption key with relay:', err?.message || err);
      return this.currentUser;
    }
  }

  public async updateName(name: string): Promise<AuthUser> {
    const trimmed = name.trim();
    if (!trimmed) {
      throw new Error('Name cannot be empty.');
    }
    const updatedUser = await this.relayClient.updateMyName(trimmed);
    this.currentUser = updatedUser;
    await this.context.secrets.store(SECRET_KEY_AUTH_USER, JSON.stringify(updatedUser));
    this._onDidChangeAuth.fire(updatedUser);
    return updatedUser;
  }

  public async logout(): Promise<void> {
    try {
      await this.relayClient.logout();
    } catch {
      // Ignore network errors on logout
    }

    await this.clearLocalSession();
    this._onDidChangeAuth.fire(null);
  }

  private async clearLocalSession(): Promise<void> {
    this.currentUser = null;
    this.relayClient.setAuthToken(null);
    await this.context.secrets.delete(SECRET_KEY_AUTH_TOKEN);
    await this.context.secrets.delete(SECRET_KEY_AUTH_USER);
  }
}
