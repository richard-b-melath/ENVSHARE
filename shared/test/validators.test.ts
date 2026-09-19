import { describe, it } from 'node:test';
import assert from 'node:assert';
import {
  validateEnvKey,
  validateComment,
  maskSecretValue,
  sanitizeVariableForDisplay,
  sanitizeVariablesForDisplay,
  isLikelySensitiveKey
} from '../src/validation/validators.js';

describe('Validators & Sanitization', () => {
  it('should validate valid environment variable keys', () => {
    assert.strictEqual(validateEnvKey('PORT').valid, true);
    assert.strictEqual(validateEnvKey('DATABASE_URL').valid, true);
    assert.strictEqual(validateEnvKey('_PRIVATE_KEY').valid, true);
    assert.strictEqual(validateEnvKey('NODE_ENV_2').valid, true);
  });

  it('should reject invalid variable keys', () => {
    assert.strictEqual(validateEnvKey('').valid, false);
    assert.strictEqual(validateEnvKey('   ').valid, false);
    assert.strictEqual(validateEnvKey('9INVALID').valid, false);
    assert.strictEqual(validateEnvKey('KEY-WITH-DASHES').valid, false);
    assert.strictEqual(validateEnvKey('KEY.WITH.DOTS').valid, false);
    assert.strictEqual(validateEnvKey('KEY WITH SPACES').valid, false);
  });

  it('should validate comments', () => {
    assert.strictEqual(validateComment('Valid comment').valid, true);
    assert.strictEqual(validateComment(undefined).valid, true);
    assert.strictEqual(validateComment('a'.repeat(2500)).valid, false);
  });

  it('should mask secret values without leaking characters', () => {
    assert.strictEqual(maskSecretValue('supersecretpassword'), '••••••••••••••••');
    assert.strictEqual(maskSecretValue('short'), '•••••');
    assert.strictEqual(maskSecretValue(''), '(empty)');
    assert.strictEqual(maskSecretValue(undefined), '');
  });

  it('should sanitize EnvironmentVariable for display by removing plaintext value', () => {
    const rawVar = {
      key: 'SECRET_API_KEY',
      value: 'raw_secret_value_12345',
      comment: 'Stripe webhook key',
      line: 12,
      isSensitive: true
    };

    const sanitized = sanitizeVariableForDisplay(rawVar);
    assert.strictEqual(sanitized.key, 'SECRET_API_KEY');
    assert.strictEqual(sanitized.comment, 'Stripe webhook key');
    assert.strictEqual(sanitized.line, 12);
    assert.strictEqual(sanitized.value, undefined);

    const listSanitized = sanitizeVariablesForDisplay([rawVar]);
    assert.strictEqual(listSanitized[0].value, undefined);
  });

  it('should correctly flag sensitive keys', () => {
    assert.strictEqual(isLikelySensitiveKey('DATABASE_URL'), true);
    assert.strictEqual(isLikelySensitiveKey('GITHUB_ACCESS_TOKEN'), true);
    assert.strictEqual(isLikelySensitiveKey('SESSION_SECRET'), true);
    assert.strictEqual(isLikelySensitiveKey('APP_PORT'), false);
    assert.strictEqual(isLikelySensitiveKey('NODE_ENV'), false);
  });
});
