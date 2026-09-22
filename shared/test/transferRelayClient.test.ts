import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import { TransferRelayClient } from '../src/index.js';

describe('TransferRelayClient', () => {
  it('should register public key and parse response', async () => {
    const mockFetch = (async (url: string, init?: RequestInit) => {
      assert.strictEqual(url, 'http://localhost:8000/keys/register');
      assert.strictEqual(init?.method, 'POST');
      const body = JSON.parse(init?.body as string);
      assert.strictEqual(body.user_id, 'alice@company.com');

      return {
        ok: true,
        status: 200,
        json: async () => ({
          user_id: 'alice@company.com',
          public_key_pem: body.public_key_pem,
          fingerprint: 'SHA256:abc12345',
          created_at: new Date().toISOString()
        })
      } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      fetchFn: mockFetch
    });

    const res = await client.registerPublicKey(
      'alice@company.com',
      '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----',
      'SHA256:abc12345'
    );

    assert.strictEqual(res.userId, 'alice@company.com');
    assert.strictEqual(res.fingerprint, 'SHA256:abc12345');
  });

  it('should fetch existing public key and return null for 404', async () => {
    const mockFetch = (async (url: string) => {
      if (url.includes('bob%40company.com') || url.includes('bob@company.com')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            user_id: 'bob@company.com',
            public_key_pem: 'pem-bob',
            fingerprint: 'SHA256:bob123',
            created_at: '2026-09-19T00:00:00Z'
          })
        } as Response;
      }
      return {
        ok: false,
        status: 404,
        json: async () => ({ detail: 'Not found' })
      } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      fetchFn: mockFetch
    });

    const bobKey = await client.getPublicKey('bob@company.com');
    assert.ok(bobKey);
    assert.strictEqual(bobKey.userId, 'bob@company.com');

    const unknownKey = await client.getPublicKey('unknown@company.com');
    assert.strictEqual(unknownKey, null);
  });

  it('should create and accept transfers', async () => {
    const mockDb = new Map<string, any>();

    const mockFetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/transfers') && init?.method === 'POST') {
        const body = JSON.parse(init?.body as string);
        const record = {
          id: body.id,
          sender_id: body.sender_id,
          recipient_id: body.recipient_id,
          status: 'pending',
          ciphertext: body.ciphertext,
          iv: body.iv,
          auth_tag: body.auth_tag,
          salt: body.salt,
          ephemeral_public_key: body.ephemeral_public_key,
          key_derivation_mode: body.key_derivation_mode,
          variable_count: body.variable_count,
          variable_names: body.variable_names,
          project_name: body.project_name,
          is_one_time: body.is_one_time,
          created_at: new Date().toISOString(),
          expires_at: body.expires_at
        };
        mockDb.set(body.id, record);
        return {
          ok: true,
          status: 201,
          json: async () => record
        } as Response;
      }

      if (url.includes('/accept') && init?.method === 'POST') {
        const id = url.split('/transfers/')[1].split('/accept')[0];
        const record = mockDb.get(id);
        record.status = 'accepted';
        record.resolved_at = new Date().toISOString();
        return {
          ok: true,
          status: 200,
          json: async () => record
        } as Response;
      }

      return {
        ok: false,
        status: 400,
        json: async () => ({ detail: 'Bad request' })
      } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      fetchFn: mockFetch
    });

    const created = await client.createTransfer({
      id: 'tx-12345',
      senderId: 'alice@company.com',
      recipientId: 'bob@company.com',
      variableCount: 1,
      variableNames: ['API_KEY'],
      isOneTime: true,
      expiresAt: new Date(Date.now() + 3600_000).toISOString(),
      encrypted: {
        ciphertext: 'aabbcc',
        iv: '112233',
        authTag: '445566',
        salt: '778899',
        keyDerivationMode: 'ecdh-hkdf-p256'
      }
    });

    assert.strictEqual(created.id, 'tx-12345');
    assert.strictEqual(created.status, 'pending');

    const accepted = await client.acceptTransfer('tx-12345', 'bob@company.com');
    assert.strictEqual(accepted.status, 'accepted');
    assert.ok(accepted.resolvedAt);
  });
});
