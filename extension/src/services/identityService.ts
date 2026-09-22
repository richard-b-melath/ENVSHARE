import * as vscode from 'vscode';
import {
  generateUserKeyPair,
  isValidPrivateKeyPem,
  isValidPublicKeyPem,
  computePublicKeyFingerprint,
  UserIdentityKeyPair
} from '@envshare/shared';

const STORAGE_KEY_USER_ID = 'envshare.identity.userId';
const SECRET_KEY_PRIVATE_PEM = 'envshare.identity.privateKeyPem';
const SECRET_KEY_PUBLIC_PEM = 'envshare.identity.publicKeyPem';

export class IdentityService {
  private readonly context: vscode.ExtensionContext;
  private keyPair?: UserIdentityKeyPair;

  constructor(context: vscode.ExtensionContext) {
    this.context = context;
  }

  public async initialize(): Promise<UserIdentityKeyPair> {
    const userId = this.context.globalState.get<string>(STORAGE_KEY_USER_ID) || 'anonymous';
    return await this.ensureIdentity(userId);
  }

  public async ensureIdentity(userId: string): Promise<UserIdentityKeyPair> {
    const storedPrivPem = await this.context.secrets.get(SECRET_KEY_PRIVATE_PEM);
    const storedPubPem = await this.context.secrets.get(SECRET_KEY_PUBLIC_PEM);

    if (storedPrivPem && storedPubPem && isValidPrivateKeyPem(storedPrivPem) && isValidPublicKeyPem(storedPubPem)) {
      this.keyPair = {
        userId,
        publicKeyPem: storedPubPem,
        privateKeyPem: storedPrivPem,
        fingerprint: computePublicKeyFingerprint(storedPubPem),
        createdAt: new Date().toISOString()
      };
      await this.context.globalState.update(STORAGE_KEY_USER_ID, userId);
      return this.keyPair;
    }

    // Generate new persistent ECDH P-256 keypair locally
    const generated = generateUserKeyPair(userId);
    this.keyPair = generated;

    await this.context.secrets.store(SECRET_KEY_PRIVATE_PEM, generated.privateKeyPem);
    await this.context.secrets.store(SECRET_KEY_PUBLIC_PEM, generated.publicKeyPem);
    await this.context.globalState.update(STORAGE_KEY_USER_ID, userId);

    return this.keyPair;
  }

  public getIdentity(): UserIdentityKeyPair | undefined {
    return this.keyPair;
  }
}
