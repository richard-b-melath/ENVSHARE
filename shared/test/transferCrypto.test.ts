import { describe, it } from 'node:test';
import * as assert from 'node:assert';
import * as crypto from 'crypto';
import {
  generateUserKeyPair,
  generateEphemeralKeyPair,
  computePublicKeyFingerprint,
  isValidPublicKeyPem,
  isValidPrivateKeyPem,
  encryptTransferPayload,
  decryptTransferPayload,
  computeAAD,
  TransferDecryptedPayload
} from '../src/index.js';

describe('Phase 2 Transfer Cryptography & Key Management', () => {
  const alice = generateUserKeyPair('alice@company.com');
  const bob = generateUserKeyPair('bob@company.com');
  const charlie = generateUserKeyPair('charlie@company.com');

  it('should generate valid ECDH P-256 keypairs with fingerprints', () => {
    assert.strictEqual(isValidPublicKeyPem(alice.publicKeyPem), true);
    assert.strictEqual(isValidPrivateKeyPem(alice.privateKeyPem), true);
    assert.ok(alice.fingerprint.startsWith('SHA256:'));
    assert.strictEqual(alice.fingerprint.length, 39);

    const recomputedFingerprint = computePublicKeyFingerprint(alice.publicKeyPem);
    assert.strictEqual(alice.fingerprint, recomputedFingerprint);
  });

  it('should generate distinct ephemeral keypairs', () => {
    const k1 = generateEphemeralKeyPair();
    const k2 = generateEphemeralKeyPair();
    assert.notStrictEqual(k1.publicKeyPem, k2.publicKeyPem);
    assert.notStrictEqual(k1.privateKeyPem, k2.privateKeyPem);
  });

  it('should successfully encrypt and decrypt a transfer between Alice and Bob via ECDH', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();
    const createdAt = new Date().toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      projectName: 'payments-service',
      createdAt,
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [
        { key: 'STRIPE_SECRET_KEY', value: 'sk_live_998877665544332211', comment: 'Production key' },
        { key: 'DB_PORT', value: '5432', comment: 'Postgres port', tags: ['database'] }
      ]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    assert.ok(encrypted.ciphertext.length > 0);
    assert.ok(encrypted.iv.length > 0);
    assert.ok(encrypted.authTag.length > 0);
    assert.ok(encrypted.salt.length > 0);
    assert.ok(encrypted.ephemeralPublicKeyPem);
    assert.strictEqual(encrypted.keyDerivationMode, 'ecdh-hkdf-p256');

    // Bob decrypts
    const decrypted = decryptTransferPayload(
      encrypted,
      {
        transferId,
        senderId: alice.userId,
        recipientId: bob.userId,
        expiresAt
      },
      {
        recipientPrivateKeyPem: bob.privateKeyPem
      }
    );

    assert.strictEqual(decrypted.transferId, transferId);
    assert.strictEqual(decrypted.senderId, alice.userId);
    assert.strictEqual(decrypted.recipientId, bob.userId);
    assert.ok(decrypted.variables);
    assert.strictEqual(decrypted.variables.length, 2);
    assert.strictEqual(decrypted.variables[0].key, 'STRIPE_SECRET_KEY');
    assert.strictEqual(decrypted.variables[0].value, 'sk_live_998877665544332211');
    assert.strictEqual(decrypted.variables[0].comment, 'Production key');
    assert.strictEqual(decrypted.variables[1].key, 'DB_PORT');
    assert.strictEqual(decrypted.variables[1].value, '5432');
  });

  it('should reject decryption when attempted by unauthorized recipient (Charlie)', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'API_KEY', value: 'secret-xyz' }]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    // Charlie tries to decrypt using Charlie's private key
    assert.throws(
      () => {
        decryptTransferPayload(
          encrypted,
          {
            transferId,
            senderId: alice.userId,
            recipientId: bob.userId,
            expiresAt
          },
          {
            recipientPrivateKeyPem: charlie.privateKeyPem
          }
        );
      },
      /Decryption failed/
    );
  });

  it('should reject tampered ciphertext with GCM authentication failure', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'API_KEY', value: 'secret-xyz' }]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    // Tamper with first character of ciphertext
    const tamperedCiphertext =
      (encrypted.ciphertext[0] === 'a' ? 'b' : 'a') + encrypted.ciphertext.slice(1);

    assert.throws(
      () => {
        decryptTransferPayload(
          { ...encrypted, ciphertext: tamperedCiphertext },
          {
            transferId,
            senderId: alice.userId,
            recipientId: bob.userId,
            expiresAt
          },
          {
            recipientPrivateKeyPem: bob.privateKeyPem
          }
        );
      },
      /Decryption failed/
    );
  });

  it('should reject tampered authentication tag', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'API_KEY', value: 'secret-xyz' }]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    const tamperedAuthTag =
      (encrypted.authTag[0] === '0' ? '1' : '0') + encrypted.authTag.slice(1);

    assert.throws(
      () => {
        decryptTransferPayload(
          { ...encrypted, authTag: tamperedAuthTag },
          {
            transferId,
            senderId: alice.userId,
            recipientId: bob.userId,
            expiresAt
          },
          {
            recipientPrivateKeyPem: bob.privateKeyPem
          }
        );
      },
      /Decryption failed/
    );
  });

  it('should reject tampered Associated Authenticated Data (AAD) when transfer metadata is modified', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'API_KEY', value: 'secret-xyz' }]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    // An attacker on the wire modifies the transferId in metadata context
    assert.throws(
      () => {
        decryptTransferPayload(
          encrypted,
          {
            transferId: crypto.randomUUID(), // modified transfer ID
            senderId: alice.userId,
            recipientId: bob.userId,
            expiresAt
          },
          {
            recipientPrivateKeyPem: bob.privateKeyPem
          }
        );
      },
      /Decryption failed/
    );

    // An attacker attempts to extend expiration in metadata context
    assert.throws(
      () => {
        decryptTransferPayload(
          encrypted,
          {
            transferId,
            senderId: alice.userId,
            recipientId: bob.userId,
            expiresAt: new Date(Date.now() + 7200_000).toISOString() // modified expiration
          },
          {
            recipientPrivateKeyPem: bob.privateKeyPem
          }
        );
      },
      /Decryption failed/
    );
  });

  it('should reject expired transfers upon decryption', () => {
    const transferId = crypto.randomUUID();
    // Expiration timestamp set in the past
    const expiredTime = new Date(Date.now() - 10_000).toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      createdAt: new Date(Date.now() - 20_000).toISOString(),
      expiresAt: expiredTime,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'API_KEY', value: 'secret-xyz' }]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    assert.throws(
      () => {
        decryptTransferPayload(
          encrypted,
          {
            transferId,
            senderId: alice.userId,
            recipientId: bob.userId,
            expiresAt: expiredTime
          },
          {
            recipientPrivateKeyPem: bob.privateKeyPem
          }
        );
      },
      /Transfer expired/
    );
  });

  it('should support passphrase-derived transfer encryption and decryption', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();
    const passphrase = 'correct-horse-battery-staple-secure-passphrase';

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: 'alice@company.com',
      recipientId: 'bob@company.com',
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'DATABASE_PASSWORD', value: 'SuperSecretDbPass123!' }]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'pbkdf2-passphrase',
      passphrase
    });

    assert.strictEqual(encrypted.keyDerivationMode, 'pbkdf2-passphrase');
    assert.strictEqual(encrypted.ephemeralPublicKeyPem, undefined);

    // Decrypt with correct passphrase
    const decrypted = decryptTransferPayload(
      encrypted,
      {
        transferId,
        senderId: 'alice@company.com',
        recipientId: 'bob@company.com',
        expiresAt
      },
      { passphrase }
    );

    assert.ok(decrypted.variables);
    assert.strictEqual(decrypted.variables[0].key, 'DATABASE_PASSWORD');
    assert.strictEqual(decrypted.variables[0].value, 'SuperSecretDbPass123!');

    // Wrong passphrase throws error
    assert.throws(
      () => {
        decryptTransferPayload(
          encrypted,
          {
            transferId,
            senderId: 'alice@company.com',
            recipientId: 'bob@company.com',
            expiresAt
          },
          { passphrase: 'wrong-incorrect-passphrase' }
        );
      },
      /Decryption failed/
    );
  });

  it('should support scrypt passphrase encryption and reject weak passphrases', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();
    const passphrase = 'correct-horse-battery-staple';
    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: 'alice@company.com',
      recipientId: 'bob@company.com',
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [{ key: 'DATABASE_PASSWORD', value: 'SuperSecretDbPass123!' }]
    };

    assert.throws(
      () => encryptTransferPayload(payload, { mode: 'scrypt-passphrase', passphrase: 'too-short' }),
      /at least 12 characters/
    );

    const encrypted = encryptTransferPayload(payload, {
      mode: 'scrypt-passphrase',
      passphrase
    });
    assert.strictEqual(encrypted.keyDerivationMode, 'scrypt-passphrase');

    const decrypted = decryptTransferPayload(
      encrypted,
      { transferId, senderId: 'alice@company.com', recipientId: 'bob@company.com', expiresAt },
      { passphrase }
    );
    assert.strictEqual(decrypted.variables?.[0].value, 'SuperSecretDbPass123!');
  });

  it('should generate identical AAD bytes for equivalent ISO timestamp representations', () => {
    const transferId = '550e8400-e29b-41d4-a716-446655440000';
    const senderId = 'usr_alice';
    const recipientId = 'usr_bob';

    const ts1 = '2026-09-23T17:00:00.000Z';
    const ts2 = '2026-09-23T17:00:00+00:00';
    const ts3 = '2026-09-23T17:00:00.000000Z';

    const aad1 = computeAAD(transferId, senderId, recipientId, ts1);
    const aad2 = computeAAD(transferId, senderId, recipientId, ts2);
    const aad3 = computeAAD(transferId, senderId, recipientId, ts3);

    assert.ok(Buffer.isBuffer(aad1));
    assert.ok(Buffer.isBuffer(aad2));
    assert.ok(Buffer.isBuffer(aad3));

    // AAD buffers must match byte-for-byte
    assert.strictEqual(aad1.equals(aad2), true, 'AAD with .000Z must equal AAD with +00:00');
    assert.strictEqual(aad1.equals(aad3), true, 'AAD with .000Z must equal AAD with .000000Z');
    assert.deepStrictEqual(JSON.parse(aad1.toString('utf8')), {
      t: transferId,
      s: senderId,
      r: recipientId,
      exp: '2026-09-23T17:00:00.000Z'
    });
  });

  it('should successfully decrypt transfer when server returns +00:00 timestamp format', () => {
    const transferId = crypto.randomUUID();
    const futureDate = new Date(Date.now() + 3600_000);
    const expirySenderFormat = futureDate.toISOString();
    const expiryServerFormat = futureDate.toISOString().replace('Z', '+00:00');

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      createdAt: new Date().toISOString(),
      expiresAt: expirySenderFormat,
      nonce: crypto.randomBytes(16).toString('hex'),
      variables: [
        { key: 'API_SECRET', value: 'top-secret-123' }
      ]
    };

    // Encrypt with JS ISO string ending in Z
    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    // Decrypt using Python-style +00:00 formatted expiresAt timestamp
    const decrypted = decryptTransferPayload(
      encrypted,
      {
        transferId,
        senderId: alice.userId,
        recipientId: bob.userId,
        expiresAt: expiryServerFormat
      },
      {
        recipientPrivateKeyPem: bob.privateKeyPem
      }
    );

    assert.strictEqual(decrypted.transferId, transferId);
    assert.ok(decrypted.variables);
    assert.strictEqual(decrypted.variables[0].key, 'API_SECRET');
    assert.strictEqual(decrypted.variables[0].value, 'top-secret-123');
  });

  it('should encrypt and decrypt file transfers preserving relative paths and zero-knowledge', () => {
    const transferId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + 3600_000).toISOString();

    const payload: TransferDecryptedPayload = {
      transferId,
      senderId: alice.userId,
      recipientId: bob.userId,
      projectName: 'ecommerce-api',
      transferType: 'files',
      createdAt: new Date().toISOString(),
      expiresAt,
      nonce: crypto.randomBytes(16).toString('hex'),
      files: [
        {
          relativePath: 'config/development.json',
          fileName: 'development.json',
          content: JSON.stringify({ database: { host: 'localhost', port: 5432 } }),
          encoding: 'utf8',
          sizeBytes: 45
        },
        {
          relativePath: 'services/api/config.yaml',
          fileName: 'config.yaml',
          content: 'env: production\nport: 8080',
          encoding: 'utf8',
          sizeBytes: 27
        }
      ]
    };

    const encrypted = encryptTransferPayload(payload, {
      mode: 'ecdh-hkdf-p256',
      recipientPublicKeyPem: bob.publicKeyPem
    });

    // Bob decrypts
    const decrypted = decryptTransferPayload(
      encrypted,
      {
        transferId,
        senderId: alice.userId,
        recipientId: bob.userId,
        expiresAt
      },
      {
        recipientPrivateKeyPem: bob.privateKeyPem
      }
    );

    assert.strictEqual(decrypted.transferId, transferId);
    assert.strictEqual(decrypted.transferType, 'files');
    assert.ok(decrypted.files);
    assert.strictEqual(decrypted.files.length, 2);
    assert.strictEqual(decrypted.files[0].relativePath, 'config/development.json');
    assert.strictEqual(decrypted.files[0].fileName, 'development.json');
    assert.strictEqual(decrypted.files[1].relativePath, 'services/api/config.yaml');
    assert.strictEqual(decrypted.files[1].fileName, 'config.yaml');
  });
});
