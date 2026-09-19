import { describe, it } from 'node:test';
import assert from 'node:assert';
import {
  EnvironmentVariable,
  SecretMetadata,
  Share,
  AccessRequest,
  AISecretRequest,
  AuditEvent
} from '../src/types/models.js';

describe('Data Models', () => {
  it('should instantiate and type-check EnvironmentVariable', () => {
    const envVar: EnvironmentVariable = {
      key: 'REDIS_PORT',
      value: '6379',
      comment: 'Redis cache port',
      line: 4,
      isSensitive: false,
      tags: ['cache', 'network'],
      sourceFile: '.env.development'
    };

    assert.strictEqual(envVar.key, 'REDIS_PORT');
    assert.strictEqual(envVar.tags?.length, 2);
  });

  it('should validate SecretMetadata integrity shape', () => {
    const meta: SecretMetadata = {
      id: 'sec-1234',
      key: 'SUPABASE_KEY',
      comment: 'Client anonymous key',
      projectId: 'proj-001',
      environmentId: 'env-prod',
      version: 1,
      fingerprint: 'e3b0c44298fc1c14',
      sizeBytes: 42,
      createdAt: '2026-09-17T16:00:00.000Z',
      updatedAt: '2026-09-17T16:00:00.000Z',
      createdBy: 'user_alice'
    };

    assert.strictEqual(meta.id, 'sec-1234');
    assert.strictEqual(meta.version, 1);
  });

  it('should validate Share model structure', () => {
    const share: Share = {
      id: 'share-999',
      senderUserId: 'user_bob',
      recipientId: 'team_frontend',
      recipientType: 'team',
      variableMetadata: [
        {
          id: 'sec-1',
          key: 'NEXT_PUBLIC_API_URL',
          version: 1,
          createdAt: '2026-09-17T16:00:00.000Z',
          updatedAt: '2026-09-17T16:00:00.000Z'
        }
      ],
      encryptedPayloadId: 'blob-abc1234',
      status: 'pending',
      createdAt: '2026-09-17T16:00:00.000Z'
    };

    assert.strictEqual(share.status, 'pending');
    assert.strictEqual(share.variableMetadata.length, 1);
  });

  it('should validate AccessRequest model structure', () => {
    const req: AccessRequest = {
      id: 'req-456',
      requesterUserId: 'user_charlie',
      requesterName: 'Charlie Dev',
      targetUserId: 'user_alice',
      requestedKeys: ['OPENAI_API_KEY', 'PINECONE_INDEX'],
      reason: 'Need for local testing of vector search component',
      status: 'pending',
      createdAt: '2026-09-17T16:00:00.000Z'
    };

    assert.strictEqual(req.requestedKeys.length, 2);
    assert.strictEqual(req.status, 'pending');
  });

  it('should validate AISecretRequest model structure', () => {
    const aiReq: AISecretRequest = {
      id: 'aireq-789',
      agentId: 'agent-cline-01',
      agentName: 'Cline Assistant',
      key: 'AWS_S3_BUCKET',
      reason: 'Configuring image upload adapter',
      targetEnvPath: '.env',
      status: 'pending',
      requestedAt: '2026-09-17T16:00:00.000Z'
    };

    assert.strictEqual(aiReq.agentName, 'Cline Assistant');
    assert.strictEqual(aiReq.status, 'pending');
  });

  it('should validate AuditEvent model structure without plaintext leaks', () => {
    const event: AuditEvent = {
      id: 'audit-001',
      timestamp: '2026-09-17T16:00:00.000Z',
      actorId: 'user_alice',
      actorType: 'user',
      action: 'secret.created',
      resourceType: 'secret',
      resourceId: 'DATABASE_URL',
      metadata: {
        key: 'DATABASE_URL',
        version: 1,
        source: 'vscode_extension'
      },
      status: 'success'
    };

    assert.strictEqual(event.actorType, 'user');
    assert.strictEqual(event.status, 'success');
  });
});
