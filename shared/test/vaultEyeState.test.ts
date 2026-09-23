import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import {
  IsolatedVaultManager,
  VaultSecretStorageAdapter,
  VaultFileStorageAdapter
} from '../src/vault/isolatedVaultManager.js';

class MockSecretStorage implements VaultSecretStorageAdapter {
  private storeMap = new Map<string, string>();
  public async get(key: string): Promise<string | undefined> {
    return this.storeMap.get(key);
  }
  public async store(key: string, value: string): Promise<void> {
    this.storeMap.set(key, value);
  }
  public async delete(key: string): Promise<void> {
    this.storeMap.delete(key);
  }
}

class MockFileStorage implements VaultFileStorageAdapter {
  public files = new Map<string, string>();
  public async readVault(safeId: string): Promise<string | null> {
    return this.files.get(`vault_${safeId}.json`) || null;
  }
  public async writeVault(safeId: string, data: string): Promise<void> {
    this.files.set(`vault_${safeId}.json`, data);
  }
}

/**
 * In-memory reveal state manager matching VaultTreeDataProvider logic.
 */
class InMemoryVaultEyeState {
  private readonly revealed = new Set<string>();

  public isRevealed(key: string): boolean {
    return this.revealed.has(key);
  }

  public toggleReveal(key: string): boolean {
    if (this.revealed.has(key)) {
      this.revealed.delete(key);
      return false;
    } else {
      this.revealed.add(key);
      return true;
    }
  }

  public showSecret(key: string): void {
    this.revealed.add(key);
  }

  public hideSecret(key: string): void {
    this.revealed.delete(key);
  }

  public clear(): void {
    this.revealed.clear();
  }

  public getDisplayValue(key: string, decryptedValue?: string): string {
    if (this.revealed.has(key) && decryptedValue !== undefined) {
      return decryptedValue;
    }
    return '••••••••';
  }
}

describe('Vault Eye / Secret Details UX Invariants', () => {
  const userId = 'usr_test_eye_ux_12345';

  function createSetup() {
    const secrets = new MockSecretStorage();
    const files = new MockFileStorage();
    const vault = new IsolatedVaultManager({
      secretStorage: secrets,
      fileStorage: files
    });
    const eyeState = new InMemoryVaultEyeState();
    return { vault, eyeState, files, secrets };
  }

  it('Requirement 1: Default state is masked/hidden', async () => {
    const { vault, eyeState } = createSetup();
    await vault.switchUser(userId);
    await vault.setSecret('API_KEY', 'my-super-secret-key-12345', { comment: 'Production API Key' });

    // Initial state check
    assert.strictEqual(eyeState.isRevealed('API_KEY'), false);
    assert.strictEqual(eyeState.getDisplayValue('API_KEY', await vault.getSecret('API_KEY')), '••••••••');
  });

  it('Requirement 2: Reveal and Hide behavior (UI-only toggle)', async () => {
    const { vault, eyeState } = createSetup();
    await vault.switchUser(userId);
    await vault.setSecret('DB_PASS', 'secret_db_pass_999');

    const realValue = await vault.getSecret('DB_PASS');
    assert.strictEqual(realValue, 'secret_db_pass_999');

    // 1. Initial: masked
    assert.strictEqual(eyeState.getDisplayValue('DB_PASS', realValue), '••••••••');

    // 2. Click Eye: reveal
    const nowRevealed = eyeState.toggleReveal('DB_PASS');
    assert.strictEqual(nowRevealed, true);
    assert.strictEqual(eyeState.isRevealed('DB_PASS'), true);
    assert.strictEqual(eyeState.getDisplayValue('DB_PASS', realValue), 'secret_db_pass_999');

    // 3. Click Eye again: hide
    const nowHidden = eyeState.toggleReveal('DB_PASS');
    assert.strictEqual(nowHidden, false);
    assert.strictEqual(eyeState.isRevealed('DB_PASS'), false);
    assert.strictEqual(eyeState.getDisplayValue('DB_PASS', realValue), '••••••••');
  });

  it('Requirement 2 & 8: Reveal state is in-memory only and not persisted to disk/vault', async () => {
    const { vault, eyeState, files } = createSetup();
    await vault.switchUser(userId);
    await vault.setSecret('SECRET_TOKEN', 'token-val-abc');

    // Reveal in UI
    eyeState.showSecret('SECRET_TOKEN');
    assert.strictEqual(eyeState.isRevealed('SECRET_TOKEN'), true);

    // Verify stored vault file on disk does NOT contain plaintext or reveal flags
    const safeId = IsolatedVaultManager.safeUserId(userId);
    const rawVaultJson = await files.readVault(safeId);
    assert.ok(rawVaultJson);
    assert.strictEqual(rawVaultJson.includes('token-val-abc'), false);
    assert.strictEqual(rawVaultJson.includes('isRevealed'), false);

    // Simulate session reset / reload
    const freshEyeState = new InMemoryVaultEyeState();
    assert.strictEqual(freshEyeState.isRevealed('SECRET_TOKEN'), false);
    assert.strictEqual(freshEyeState.getDisplayValue('SECRET_TOKEN', await vault.getSecret('SECRET_TOKEN')), '••••••••');
  });

  it('Requirement 6: Logout clears reveal state and locks vault', async () => {
    const { vault, eyeState } = createSetup();
    await vault.switchUser(userId);
    await vault.setSecret('JWT_SECRET', 'jwt-secret-xyz');

    eyeState.showSecret('JWT_SECRET');
    assert.strictEqual(eyeState.isRevealed('JWT_SECRET'), true);

    // Logout
    await vault.switchUser(null);
    eyeState.clear();

    // Verify reveal state and vault access are purged
    assert.strictEqual(eyeState.isRevealed('JWT_SECRET'), false);
    assert.strictEqual((await vault.listSecrets()).length, 0);

    await assert.rejects(
      async () => vault.getSecret('JWT_SECRET'),
      /Cannot access vault: No authenticated user session/
    );
  });

  it('Requirement 3 & 5: Metadata listing never exposes plaintext secret values', async () => {
    const { vault } = createSetup();
    await vault.switchUser(userId);
    await vault.setSecret('STRIPE_KEY', 'sk_live_very_secret_key', {
      comment: 'Live Stripe Key',
      projectId: 'PaymentService'
    });

    const metadataList = await vault.listSecrets();
    assert.strictEqual(metadataList.length, 1);
    const meta = metadataList[0];

    assert.strictEqual(meta.key, 'STRIPE_KEY');
    assert.strictEqual(meta.comment, 'Live Stripe Key');
    assert.strictEqual(meta.projectId, 'PaymentService');
    assert.strictEqual(meta.version, 1);
    assert.ok(meta.fingerprint);

    // Metadata object must NOT contain plaintext or ciphertext
    assert.strictEqual((meta as any).value, undefined);
    assert.strictEqual((meta as any).ciphertext, undefined);
  });
});
