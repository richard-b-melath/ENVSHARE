import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import {
  IsolatedVaultManager,
  VaultSecretStorageAdapter,
  VaultFileStorageAdapter
} from '../src/vault/isolatedVaultManager.js';
import { LocalEncryptedVault } from '../src/vault/localEncryptedVault.js';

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
  public legacyContent: string | null = null;
  public legacyMigrated = false;

  public async readVault(safeId: string): Promise<string | null> {
    return this.files.get(`vault_${safeId}.json`) || null;
  }

  public async writeVault(safeId: string, data: string): Promise<void> {
    this.files.set(`vault_${safeId}.json`, data);
  }

  public async readLegacyVault(): Promise<string | null> {
    return this.legacyContent;
  }

  public async markLegacyVaultMigrated(): Promise<void> {
    this.legacyMigrated = true;
    this.legacyContent = null;
  }
}

describe('IsolatedVaultManager - Per-User Vault Isolation', () => {
  const userA = {
    userId: 'usr_aaaa1111_auth_identity',
    email: 'alice@example.com',
    name: 'Alice Developer'
  };

  const userB = {
    userId: 'usr_bbbb2222_auth_identity',
    email: 'bob@example.com',
    name: 'Bob Reviewer'
  };

  function createManager(): {
    manager: IsolatedVaultManager;
    secrets: MockSecretStorage;
    files: MockFileStorage;
  } {
    const secrets = new MockSecretStorage();
    const files = new MockFileStorage();
    const manager = new IsolatedVaultManager({
      secretStorage: secrets,
      fileStorage: files
    });
    return { manager, secrets, files };
  }

  it('Test A & B — Account Isolation & Reverse Isolation', async () => {
    const { manager } = createManager();

    // 1. Authenticate as User A and store secret
    await manager.switchUser(userA.userId);
    assert.strictEqual(manager.getActiveUserId(), userA.userId);
    await manager.setSecret('API_KEY', 'A_SECRET_KEY_123', { comment: 'Alice API Key' });

    assert.strictEqual(await manager.getSecret('API_KEY'), 'A_SECRET_KEY_123');

    // 2. Switch to User B
    await manager.switchUser(userB.userId);
    assert.strictEqual(manager.getActiveUserId(), userB.userId);

    // User B must NOT see User A's secret
    assert.strictEqual(await manager.getSecret('API_KEY'), undefined);
    const bSecrets = await manager.listSecrets();
    assert.strictEqual(bSecrets.length, 0);

    // 3. User B stores their own secret under the same key
    await manager.setSecret('API_KEY', 'B_SECRET_KEY_999', { comment: 'Bob API Key' });
    assert.strictEqual(await manager.getSecret('API_KEY'), 'B_SECRET_KEY_999');

    // 4. Switch back to User A
    await manager.switchUser(userA.userId);
    assert.strictEqual(await manager.getSecret('API_KEY'), 'A_SECRET_KEY_123');
    assert.notStrictEqual(await manager.getSecret('API_KEY'), 'B_SECRET_KEY_999');
  });

  it('Test C — Persistence Across Account Switches', async () => {
    const { manager } = createManager();

    // Store in User A
    await manager.switchUser(userA.userId);
    await manager.setSecret('DB_PASSWORD', 'super-secret-a-pass');
    await manager.setSecret('STRIPE_KEY', 'sk_live_alice');

    // Switch to User B and store secrets
    await manager.switchUser(userB.userId);
    await manager.setSecret('AWS_SECRET', 'aws-secret-bob');

    // Switch back to User A and verify everything is intact
    await manager.switchUser(userA.userId);
    assert.strictEqual(await manager.getSecret('DB_PASSWORD'), 'super-secret-a-pass');
    assert.strictEqual(await manager.getSecret('STRIPE_KEY'), 'sk_live_alice');
    assert.strictEqual(await manager.getSecret('AWS_SECRET'), undefined);

    const aList = await manager.listSecrets();
    assert.strictEqual(aList.length, 2);
  });

  it('Test D — Logout Behavior (Clears Active State)', async () => {
    const { manager } = createManager();

    // Authenticate and write secret
    await manager.switchUser(userA.userId);
    await manager.setSecret('TOKEN', 'jwt-token-val');

    // Logout
    await manager.switchUser(null);
    assert.strictEqual(manager.getActiveUserId(), null);
    assert.strictEqual(manager.isAuthenticated(), false);

    // In-memory list returns empty safely for UI
    const secrets = await manager.listSecrets();
    assert.strictEqual(secrets.length, 0);

    // Any access/mutation must reject with explicit auth error
    await assert.rejects(
      async () => manager.getSecret('TOKEN'),
      /Cannot access vault: No authenticated user session/
    );

    await assert.rejects(
      async () => manager.setSecret('NEW_KEY', 'val'),
      /Cannot access vault: No authenticated user session/
    );

    await assert.rejects(
      async () => manager.deleteSecret('TOKEN'),
      /Cannot access vault: No authenticated user session/
    );
  });

  it('Test E — No Identity / Unauthenticated Access Fails Safely', async () => {
    const { manager } = createManager();

    // Without ever calling switchUser
    assert.strictEqual(manager.isAuthenticated(), false);

    await assert.rejects(
      async () => manager.getSecret('ANY_SECRET'),
      /Cannot access vault: No authenticated user session/
    );

    await assert.rejects(
      async () => manager.hasSecret('ANY_SECRET'),
      /Cannot access vault: No authenticated user session/
    );

    await assert.rejects(
      async () => manager.clear(),
      /Cannot access vault: No authenticated user session/
    );
  });

  it('Test F — Name and Profile Change Preserves Vault Ownership', async () => {
    const { manager } = createManager();

    // Initial session with userA
    await manager.switchUser(userA.userId);
    await manager.setSecret('SECRET_VAL', 'persistent-value');

    // Simulate name change in Auth (userId stays the same)
    const updatedUserA = { ...userA, name: 'Alice New Legal Name' };
    // Switching user with same userId keeps access
    await manager.switchUser(updatedUserA.userId);
    assert.strictEqual(await manager.getSecret('SECRET_VAL'), 'persistent-value');
  });

  it('Test G — Legacy Single Vault Is Not Auto-Assigned and Requires Explicit Migration', async () => {
    const { manager, files, secrets } = createManager();

    // Prepare a legacy vault mock with a legacy seed and entry
    const legacySeed = 'legacy-global-master-seed-xyz';
    await secrets.store('envshare.vault.masterSeed', legacySeed);

    let savedLegacy = '';
    const tempVault = new LocalEncryptedVault({
      masterKeySeed: legacySeed,
      storageAdapter: {
        load: async () => null,
        save: async data => {
          savedLegacy = data;
        }
      }
    });
    await tempVault.init();
    await tempVault.setSecret('LEGACY_DB_URL', 'postgres://legacy:5432/db', {
      comment: 'Legacy secret'
    });

    files.legacyContent = savedLegacy;

    // Verify legacy vault exists
    assert.strictEqual(await manager.hasLegacyVault(), true);

    // User A logs in. Legacy vault must NOT be auto-assigned!
    await manager.switchUser(userA.userId);
    assert.strictEqual(await manager.getSecret('LEGACY_DB_URL'), undefined);
    assert.strictEqual((await manager.listSecrets()).length, 0);

    // Explicit migration requested for User A
    const result = await manager.importLegacyVault();
    assert.strictEqual(result.importedCount, 1);

    // Now User A has the migrated secret under their own isolated vault
    assert.strictEqual(await manager.getSecret('LEGACY_DB_URL'), 'postgres://legacy:5432/db');
    assert.strictEqual(files.legacyMigrated, true);

    // User B logs in. User B does NOT get the legacy secret or User A's secret
    await manager.switchUser(userB.userId);
    assert.strictEqual(await manager.getSecret('LEGACY_DB_URL'), undefined);
    assert.strictEqual((await manager.listSecrets()).length, 0);
  });
});
