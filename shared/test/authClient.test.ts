import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import { TransferRelayClient } from '../src/index.js';

describe('TransferRelayClient Auth & Identity', () => {
  it('should request OTP and handle response', async () => {
    const mockFetch = (async (url: string, init?: RequestInit) => {
      assert.strictEqual(url, 'http://localhost:8000/auth/request-otp');
      assert.strictEqual(init?.method, 'POST');
      const body = JSON.parse(init?.body as string);
      assert.strictEqual(body.email, 'richard@example.com');

      return {
        ok: true,
        status: 200,
        json: async () => ({
          message: 'Verification code sent',
          email: 'richard@example.com',
          expires_in_minutes: 10
        })
      } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      fetchFn: mockFetch
    });

    const res = await client.requestOtp('richard@example.com');
    assert.strictEqual(res.email, 'richard@example.com');
    assert.strictEqual(res.expiresInMinutes, 10);
  });

  it('should verify OTP, store JWT token, and fetch user profile', async () => {
    let capturedAuthHeader: string | undefined;

    const mockFetch = (async (url: string, init?: RequestInit) => {
      const headers = (init?.headers || {}) as Record<string, string>;
      capturedAuthHeader = headers['Authorization'];

      if (url.endsWith('/auth/verify-otp') && init?.method === 'POST') {
        const body = JSON.parse(init?.body as string);
        assert.strictEqual(body.otp, '123456');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            user: {
              user_id: 'usr_abc123',
              email: 'alice@company.com',
              name: 'Alice',
              email_verified: true,
              created_at: '2026-09-19T00:00:00Z'
            },
            access_token: 'jwt.token.alice',
            token_type: 'Bearer'
          })
        } as Response;
      }

      if (url.endsWith('/auth/me') && init?.method === 'GET') {
        assert.strictEqual(capturedAuthHeader, 'Bearer jwt.token.alice');
        return {
          ok: true,
          status: 200,
          json: async () => ({
            user_id: 'usr_abc123',
            email: 'alice@company.com',
            name: 'Alice',
            email_verified: true,
            created_at: '2026-09-19T00:00:00Z'
          })
        } as Response;
      }

      return {
        ok: false,
        status: 400,
        json: async () => ({ detail: 'Unhandled route' })
      } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      fetchFn: mockFetch
    });

    const session = await client.verifyOtp('alice@company.com', '123456', 'Alice');
    assert.strictEqual(session.accessToken, 'jwt.token.alice');
    assert.strictEqual(session.user.userId, 'usr_abc123');
    assert.strictEqual(client.getAuthToken(), 'jwt.token.alice');

    const me = await client.getCurrentUser();
    assert.strictEqual(me.userId, 'usr_abc123');
    assert.strictEqual(me.name, 'Alice');
  });

  it('should register caller encryption key and search users', async () => {
    let storedKey: string | undefined;

    const mockFetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/users/me/encryption-key') && init?.method === 'PUT') {
        const body = JSON.parse(init?.body as string);
        storedKey = body.public_key_pem;
        return {
          ok: true,
          status: 200,
          json: async () => ({
            user_id: 'usr_alice',
            email: 'alice@company.com',
            name: 'Alice',
            email_verified: true,
            encryption_public_key: body.public_key_pem,
            encryption_key_fingerprint: body.fingerprint,
            created_at: '2026-09-19T00:00:00Z'
          })
        } as Response;
      }

      if (url.includes('/users/search?q=bob') && init?.method === 'GET') {
        return {
          ok: true,
          status: 200,
          json: async () => [
            {
              user_id: 'usr_bob',
              name: 'Bob Jones',
              email: 'bob@company.com',
              encryption_public_key: 'PEM_BOB_KEY',
              encryption_key_fingerprint: 'SHA256:bobfingerprint'
            }
          ]
        } as Response;
      }

      return {
        ok: false,
        status: 400,
        json: async () => ({ detail: 'Not found' })
      } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      authToken: 'jwt.token.alice',
      fetchFn: mockFetch
    });

    const updatedUser = await client.registerMyEncryptionKey('PEM_ALICE_KEY', 'SHA256:alicefingerprint');
    assert.strictEqual(updatedUser.encryptionPublicKey, 'PEM_ALICE_KEY');
    assert.strictEqual(storedKey, 'PEM_ALICE_KEY');

    const searchResults = await client.searchUsers('bob');
    assert.strictEqual(searchResults.length, 1);
    assert.strictEqual(searchResults[0].name, 'Bob Jones');
    assert.strictEqual(searchResults[0].encryptionPublicKey, 'PEM_BOB_KEY');
  });

  it('should logout and clear auth token', async () => {
    let logoutCalled = false;
    const mockFetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/auth/logout') && init?.method === 'POST') {
        logoutCalled = true;
        return {
          ok: true,
          status: 200,
          json: async () => ({ status: 'success', logged_out: true })
        } as Response;
      }
      return { ok: true, status: 200, json: async () => ({}) } as Response;
    }) as typeof fetch;

    const client = new TransferRelayClient({
      baseUrl: 'http://localhost:8000',
      authToken: 'jwt.sample.token',
      fetchFn: mockFetch
    });

    assert.strictEqual(client.getAuthToken(), 'jwt.sample.token');
    const result = await client.logout();
    assert.strictEqual(result, true);
    assert.strictEqual(logoutCalled, true);
    assert.strictEqual(client.getAuthToken(), null);
  });
});
