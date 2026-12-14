export interface TrustedFingerprintStorage {
  get(key: string): Promise<string | undefined>;
  store(key: string, value: string): Promise<void>;
  delete?(key: string): Promise<void>;
}

export type RecipientTrustStatus =
  | { status: 'first-use'; fingerprint: string }
  | { status: 'unchanged'; fingerprint: string }
  | { status: 'changed'; previousFingerprint: string; fingerprint: string };

export class RecipientTrustStore {
  private readonly storage: TrustedFingerprintStorage;

  constructor(storage: TrustedFingerprintStorage) {
    this.storage = storage;
  }

  private storageKey(recipientId: string): string {
    const normalized = recipientId.trim().toLowerCase();
    return `envshare.trustedRecipient.${normalized}`;
  }

  public async inspect(
    recipientId: string,
    fingerprint: string,
  ): Promise<RecipientTrustStatus> {
    const normalizedRecipient = recipientId.trim();
    if (!normalizedRecipient) {
      throw new Error('Recipient cannot be empty.');
    }
    if (!fingerprint.trim()) {
      throw new Error('Recipient fingerprint cannot be empty.');
    }

    const previous = await this.storage.get(this.storageKey(normalizedRecipient));
    if (!previous) {
      return { status: 'first-use', fingerprint };
    }
    if (previous === fingerprint) {
      return { status: 'unchanged', fingerprint };
    }
    return {
      status: 'changed',
      previousFingerprint: previous,
      fingerprint,
    };
  }

  public async trust(recipientId: string, fingerprint: string): Promise<void> {
    if (!recipientId.trim() || !fingerprint.trim()) {
      throw new Error('Recipient and fingerprint are required.');
    }
    await this.storage.store(this.storageKey(recipientId), fingerprint);
  }

  public async getTrustedFingerprint(
    recipientId: string,
  ): Promise<string | undefined> {
    return this.storage.get(this.storageKey(recipientId));
  }

  public async forget(recipientId: string): Promise<void> {
    if (this.storage.delete) {
      await this.storage.delete(this.storageKey(recipientId));
    }
  }
}
