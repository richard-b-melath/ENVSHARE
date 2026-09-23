import {
  CreateTransferRequest,
  PublicKeyRecordDto,
  TransferPackage
} from '../types/transfer.js';
import {
  AuthSession,
  AuthUser,
  RequestOtpResponse,
  UserSearchResult
} from '../types/auth.js';

export interface RelayClientOptions {
  baseUrl?: string;
  authToken?: string | null;
  fetchFn?: typeof fetch;
}

export class TransferRelayClient {
  private readonly baseUrl: string;
  private authToken: string | null = null;
  private readonly fetchImpl: typeof fetch;

  constructor(options: RelayClientOptions = {}) {
    this.baseUrl = (options.baseUrl || 'http://127.0.0.1:8000').replace(/\/+$/, '');
    this.authToken = options.authToken || null;
    this.fetchImpl = options.fetchFn || globalThis.fetch.bind(globalThis);
  }

  public setAuthToken(token: string | null): void {
    this.authToken = token;
  }

  public getAuthToken(): string | null {
    return this.authToken;
  }

  private getHeaders(extraHeaders: Record<string, string> = {}): Record<string, string> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...extraHeaders
    };
    if (this.authToken) {
      headers['Authorization'] = `Bearer ${this.authToken}`;
    }
    return headers;
  }

  public async healthCheck(): Promise<boolean> {
    try {
      const res = await this.fetchImpl(`${this.baseUrl}/health`);
      return res.ok;
    } catch {
      return false;
    }
  }

  // ----------------- Authentication Endpoints -----------------

  public async requestOtp(email: string): Promise<RequestOtpResponse> {
    const res = await this.fetchImpl(`${this.baseUrl}/auth/request-otp`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ email })
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(errBody);
    }

    const data = await res.json();
    return {
      message: data.message,
      email: data.email,
      expiresInMinutes: data.expires_in_minutes,
      isExistingUser: Boolean(data.is_existing_user)
    };
  }

  public async verifyOtp(email: string, otp: string, name?: string): Promise<AuthSession> {
    const res = await this.fetchImpl(`${this.baseUrl}/auth/verify-otp`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({ email, otp, name })
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(errBody);
    }

    const data = await res.json();
    const session: AuthSession = {
      user: this.mapUserRecord(data.user),
      accessToken: data.access_token,
      tokenType: data.token_type || 'Bearer'
    };
    this.setAuthToken(session.accessToken);
    return session;
  }

  public async getCurrentUser(): Promise<AuthUser> {
    const res = await this.fetchImpl(`${this.baseUrl}/auth/me`, {
      method: 'GET',
      headers: this.getHeaders()
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Authentication error: ${errBody}`);
    }

    const data = await res.json();
    return this.mapUserRecord(data);
  }

  public async logout(): Promise<boolean> {
    try {
      await this.fetchImpl(`${this.baseUrl}/auth/logout`, {
        method: 'POST',
        headers: this.getHeaders()
      });
    } catch {
      // Ignore network errors on logout
    } finally {
      this.setAuthToken(null);
    }
    return true;
  }

  // ----------------- User Search & Key Management -----------------

  public async searchUsers(query: string): Promise<UserSearchResult[]> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/users/search?q=${encodeURIComponent(query)}`,
      {
        method: 'GET',
        headers: this.getHeaders()
      }
    );

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to search users: ${errBody}`);
    }

    const list = await res.json();
    return Array.isArray(list)
      ? list.map((item: any) => ({
          userId: item.user_id,
          name: item.name,
          email: item.email,
          encryptionPublicKey: item.encryption_public_key,
          encryptionKeyFingerprint: item.encryption_key_fingerprint
        }))
      : [];
  }

  public async registerMyEncryptionKey(
    publicKeyPem: string,
    fingerprint: string
  ): Promise<AuthUser> {
    const res = await this.fetchImpl(`${this.baseUrl}/users/me/encryption-key`, {
      method: 'PUT',
      headers: this.getHeaders(),
      body: JSON.stringify({
        public_key_pem: publicKeyPem,
        fingerprint
      })
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to register encryption key: ${errBody}`);
    }

    const data = await res.json();
    return this.mapUserRecord(data);
  }

  public async updateMyName(name: string): Promise<AuthUser> {
    const res = await this.fetchImpl(`${this.baseUrl}/users/me/name`, {
      method: 'PUT',
      headers: this.getHeaders(),
      body: JSON.stringify({ name })
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to update name: ${errBody}`);
    }

    const data = await res.json();
    return this.mapUserRecord(data);
  }

  // ----------------- Legacy Public Key Endpoints -----------------

  public async registerPublicKey(
    userId: string,
    publicKeyPem: string,
    fingerprint: string
  ): Promise<PublicKeyRecordDto> {
    const res = await this.fetchImpl(`${this.baseUrl}/keys/register`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        user_id: userId,
        public_key_pem: publicKeyPem,
        fingerprint
      })
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to register public key: ${errBody}`);
    }

    const data = await res.json();
    return {
      userId: data.user_id,
      publicKeyPem: data.public_key_pem,
      fingerprint: data.fingerprint,
      createdAt: data.created_at
    };
  }

  public async getPublicKey(userId: string): Promise<PublicKeyRecordDto | null> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/keys/${encodeURIComponent(userId)}`,
      {
        headers: this.getHeaders()
      }
    );
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to fetch public key for ${userId}: ${errBody}`);
    }

    const data = await res.json();
    return {
      userId: data.user_id,
      publicKeyPem: data.public_key_pem,
      fingerprint: data.fingerprint,
      createdAt: data.created_at
    };
  }

  // ----------------- Transfers Endpoints -----------------

  public async createTransfer(req: CreateTransferRequest): Promise<TransferPackage> {
    const res = await this.fetchImpl(`${this.baseUrl}/transfers`, {
      method: 'POST',
      headers: this.getHeaders(),
      body: JSON.stringify({
        id: req.id,
        sender_id: req.senderId,
        recipient_id: req.recipientId,
        ciphertext: req.encrypted.ciphertext,
        iv: req.encrypted.iv,
        auth_tag: req.encrypted.authTag,
        salt: req.encrypted.salt,
        ephemeral_public_key: req.encrypted.ephemeralPublicKeyPem,
        key_derivation_mode: req.encrypted.keyDerivationMode,
        transfer_type: req.transferType || 'variables',
        variable_count: req.variableCount || 0,
        variable_names: req.variableNames || [],
        file_count: req.fileCount || 0,
        file_names: req.fileNames || [],
        project_name: req.projectName,
        is_one_time: req.isOneTime,
        expires_at: req.expiresAt
      })
    });

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to create transfer: ${errBody}`);
    }

    const data = await res.json();
    return this.mapTransferRecord(data);
  }

  public async getTransfer(transferId: string): Promise<TransferPackage> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/transfers/${encodeURIComponent(transferId)}`,
      {
        headers: this.getHeaders()
      }
    );
    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to fetch transfer ${transferId}: ${errBody}`);
    }

    const data = await res.json();
    return this.mapTransferRecord(data);
  }

  public async acceptTransfer(transferId: string, recipientId?: string): Promise<TransferPackage> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/transfers/${encodeURIComponent(transferId)}/accept`,
      {
        method: 'POST',
        headers: this.getHeaders(),
        body: JSON.stringify({ recipient_id: recipientId })
      }
    );

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to accept transfer: ${errBody}`);
    }

    const data = await res.json();
    return this.mapTransferRecord(data);
  }

  public async rejectTransfer(
    transferId: string,
    recipientId?: string,
    reason?: string
  ): Promise<TransferPackage> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/transfers/${encodeURIComponent(transferId)}/reject`,
      {
        method: 'POST',
        headers: this.getHeaders(),
        body: JSON.stringify({ recipient_id: recipientId, reason })
      }
    );

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to reject transfer: ${errBody}`);
    }

    const data = await res.json();
    return this.mapTransferRecord(data);
  }

  public async revokeTransfer(transferId: string, senderId?: string): Promise<TransferPackage> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/transfers/${encodeURIComponent(transferId)}/revoke`,
      {
        method: 'POST',
        headers: this.getHeaders(),
        body: JSON.stringify({ sender_id: senderId })
      }
    );

    if (!res.ok) {
      const errBody = await this.safeError(res);
      throw new Error(`Failed to revoke transfer: ${errBody}`);
    }

    const data = await res.json();
    return this.mapTransferRecord(data);
  }

  public async listInboundTransfers(recipientId: string): Promise<TransferPackage[]> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/transfers/inbound/${encodeURIComponent(recipientId)}`,
      {
        headers: this.getHeaders()
      }
    );
    if (!res.ok) {
      return [];
    }
    const list = await res.json();
    return Array.isArray(list) ? list.map(item => this.mapTransferRecord(item)) : [];
  }

  public async listOutboundTransfers(senderId: string): Promise<TransferPackage[]> {
    const res = await this.fetchImpl(
      `${this.baseUrl}/transfers/outbound/${encodeURIComponent(senderId)}`,
      {
        headers: this.getHeaders()
      }
    );
    if (!res.ok) {
      return [];
    }
    const list = await res.json();
    return Array.isArray(list) ? list.map(item => this.mapTransferRecord(item)) : [];
  }

  private mapUserRecord(data: any): AuthUser {
    return {
      userId: data.user_id,
      email: data.email,
      name: data.name,
      emailVerified: Boolean(data.email_verified),
      encryptionPublicKey: data.encryption_public_key,
      encryptionKeyFingerprint: data.encryption_key_fingerprint,
      createdAt: data.created_at
    };
  }

  private mapTransferRecord(data: any): TransferPackage {
    return {
      id: data.id,
      senderId: data.sender_id,
      recipientId: data.recipient_id,
      status: data.status,
      encrypted: {
        ciphertext: data.ciphertext,
        iv: data.iv,
        authTag: data.auth_tag,
        salt: data.salt,
        ephemeralPublicKeyPem: data.ephemeral_public_key,
        keyDerivationMode: data.key_derivation_mode
      },
      variableCount: data.variable_count || 0,
      variableNames: data.variable_names || [],
      transferType: data.transfer_type || (data.file_count && data.file_count > 0 ? 'files' : 'variables'),
      fileCount: data.file_count || 0,
      fileNames: data.file_names || [],
      projectName: data.project_name,
      isOneTime: Boolean(data.is_one_time),
      createdAt: data.created_at,
      expiresAt: data.expires_at,
      resolvedAt: data.resolved_at
    };
  }

  private async safeError(res: Response): Promise<string> {
    try {
      const json = await res.json();
      return json.detail || json.message || `HTTP ${res.status}`;
    } catch {
      return `HTTP ${res.status} ${res.statusText}`;
    }
  }
}
