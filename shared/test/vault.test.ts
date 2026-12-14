import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert';
import { LocalEncryptedVault } from '../src/vault/localEncryptedVault.js';

describe('LocalEncryptedVault', () => {
  let vault: LocalEncryptedVault;

  beforeEach(() => {
    vault = new LocalEncryptedVault({ masterKeySeed: 'test-seed-key-1234567890' });
  });

  it('should set and get secret values correctly', async () => {
    await vault.setSecret('API_KEY', 'sk_live_abcdef123456', { comment: 'Production Stripe key' });

    const retrieved = await vault.getSecret('API_KEY');
    assert.strictEqual(retrieved, 'sk_live_abcdef123456');

    const exists = await vault.hasSecret('API_KEY');
    assert.strictEqual(exists, true);
  });

  it('should return undefined for non-existent secrets', async () => {
    const val = await vault.getSecret('NON_EXISTENT');
    assert.strictEqual(val, undefined);

    const exists = await vault.hasSecret('NON_EXISTENT');
    assert.strictEqual(exists, false);
  });

  it('should list secret metadata without leaking plaintext values', async () => {
    await vault.setSecret('DB_PASS', 'p@ssw0rd!123', { comment: 'Database master password', projectId: 'proj-1' });
    await vault.setSecret('JWT_SECRET', 'super-secret-token-key');

    const metadataList = await vault.listSecrets();
    assert.strictEqual(metadataList.length, 2);

    const dbMeta = metadataList.find(m => m.key === 'DB_PASS');
    assert.ok(dbMeta);
    assert.strictEqual(dbMeta.key, 'DB_PASS');
    assert.strictEqual(dbMeta.comment, 'Database master password');
    assert.strictEqual(dbMeta.projectId, 'proj-1');
    assert.strictEqual(dbMeta.version, 1);
    assert.ok(dbMeta.fingerprint);
    // Plaintext or ciphertext MUST NOT exist on the metadata object
    assert.strictEqual((dbMeta as any).value, undefined);
    assert.strictEqual((dbMeta as any).ciphertext, undefined);
  });

  it('should increment version when updating existing secret', async () => {
    await vault.setSecret('AUTH_TOKEN', 'token-v1');
    const meta1 = (await vault.listSecrets()).find(m => m.key === 'AUTH_TOKEN');
    assert.strictEqual(meta1?.version, 1);

    await vault.setSecret('AUTH_TOKEN', 'token-v2');
    const meta2 = (await vault.listSecrets()).find(m => m.key === 'AUTH_TOKEN');
    assert.strictEqual(meta2?.version, 2);

    const currentVal = await vault.getSecret('AUTH_TOKEN');
    assert.strictEqual(currentVal, 'token-v2');
  });

  it('should delete a secret and return deletion status', async () => {
    await vault.setSecret('TEMP_SECRET', 'delete-me');
    assert.strictEqual(await vault.hasSecret('TEMP_SECRET'), true);

    const deleted = await vault.deleteSecret('TEMP_SECRET');
    assert.strictEqual(deleted, true);
    assert.strictEqual(await vault.hasSecret('TEMP_SECRET'), false);
    assert.strictEqual(await vault.getSecret('TEMP_SECRET'), undefined);

    const deletedAgain = await vault.deleteSecret('TEMP_SECRET');
    assert.strictEqual(deletedAgain, false);
  });

  it('should reject invalid secret keys with clear errors', async () => {
    await assert.rejects(async () => {
      await vault.setSecret('123_INVALID', 'val');
    }, /invalid/i);

    await assert.rejects(async () => {
      await vault.setSecret('KEY WITH SPACES', 'val');
    }, /invalid/i);
  });

  it('should support persistence via storage adapter', async () => {
    let storageContent: string | null = null;
    const adapter = {
      load: async () => storageContent,
      save: async (data: string) => {
        storageContent = data;
      }
    };

    const vault1 = new LocalEncryptedVault({ masterKeySeed: 'persist-seed', storageAdapter: adapter });
    await vault1.setSecret('PERSISTENT_KEY', 'saved-secret-value');

    assert.ok(typeof storageContent === 'string');
    // Verify ciphertext in storage does NOT contain plaintext
    assert.ok(!(storageContent as string).includes('saved-secret-value'));

    const vault2 = new LocalEncryptedVault({ masterKeySeed: 'persist-seed', storageAdapter: adapter });
    await vault2.init();

    const retrieved = await vault2.getSecret('PERSISTENT_KEY');
    assert.strictEqual(retrieved, 'saved-secret-value');
  });

  it('should reject persisted entries decrypted under another account identity', async () => {
    let storageContent: string | null = null;
    const adapter = {
      load: async () => storageContent,
      save: async (data: string) => {
        storageContent = data;
      }
    };

    const aliceVault = new LocalEncryptedVault({
      masterKeySeed: 'shared-seed-for-identity-test',
      accountIdentity: 'usr_alice',
      storageAdapter: adapter
    });
    await aliceVault.setSecret('ACCOUNT_TOKEN', 'alice-only-value');

    const bobVault = new LocalEncryptedVault({
      masterKeySeed: 'shared-seed-for-identity-test',
      accountIdentity: 'usr_bob',
      storageAdapter: adapter
    });
    await bobVault.init();
    await assert.rejects(
      async () => bobVault.getSecret('ACCOUNT_TOKEN'),
      /Failed to decrypt secret/
    );
  });
});
