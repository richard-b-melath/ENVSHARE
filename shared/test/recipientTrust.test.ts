import { describe, it } from 'node:test';
import assert from 'node:assert';
import { RecipientTrustStore } from '../src/security/recipientTrust.js';

class MemoryTrustStorage {
  public values = new Map<string, string>();

  async get(key: string): Promise<string | undefined> {
    return this.values.get(key);
  }

  async store(key: string, value: string): Promise<void> {
    this.values.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.values.delete(key);
  }
}

describe('RecipientTrustStore', () => {
  it('handles first use without trusting before explicit confirmation', async () => {
    const storage = new MemoryTrustStorage();
    const store = new RecipientTrustStore(storage);
    const result = await store.inspect('alice@example.com', 'SHA256:first');
    assert.deepStrictEqual(result, {
      status: 'first-use',
      fingerprint: 'SHA256:first'
    });
    assert.strictEqual(await store.getTrustedFingerprint('alice@example.com'), undefined);
  });

  it('accepts unchanged recipient fingerprints', async () => {
    const storage = new MemoryTrustStorage();
    const store = new RecipientTrustStore(storage);
    await store.trust('alice@example.com', 'SHA256:same');
    const result = await store.inspect('ALICE@example.com', 'SHA256:same');
    assert.strictEqual(result.status, 'unchanged');
  });

  it('detects changed fingerprints and does not overwrite on rejection', async () => {
    const storage = new MemoryTrustStorage();
    const store = new RecipientTrustStore(storage);
    await store.trust('alice@example.com', 'SHA256:old');
    const result = await store.inspect('alice@example.com', 'SHA256:new');
    assert.strictEqual(result.status, 'changed');
    if (result.status === 'changed') {
      assert.strictEqual(result.previousFingerprint, 'SHA256:old');
      assert.strictEqual(result.fingerprint, 'SHA256:new');
    }
    assert.strictEqual(await store.getTrustedFingerprint('alice@example.com'), 'SHA256:old');
  });

  it('stores a legitimate confirmed key rotation', async () => {
    const storage = new MemoryTrustStorage();
    const store = new RecipientTrustStore(storage);
    await store.trust('alice@example.com', 'SHA256:old');
    await store.trust('alice@example.com', 'SHA256:new');
    assert.strictEqual(await store.getTrustedFingerprint('alice@example.com'), 'SHA256:new');
  });

  it('can forget trusted state explicitly', async () => {
    const storage = new MemoryTrustStorage();
    const store = new RecipientTrustStore(storage);
    await store.trust('alice@example.com', 'SHA256:first');
    await store.forget('alice@example.com');
    assert.strictEqual(await store.getTrustedFingerprint('alice@example.com'), undefined);
  });
});
