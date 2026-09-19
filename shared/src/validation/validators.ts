/**
 * Validation and sanitization utilities for EnvShare.
 */

import { EnvironmentVariable } from '../types/models.js';

/**
 * Standard environment variable naming pattern:
 * Must start with letter or underscore, followed by letters, digits, or underscores.
 */
export const ENV_KEY_REGEX = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Validates an environment variable key name.
 *
 * @param key Variable key to check
 * @returns Object indicating validity and optional error reason
 */
export function validateEnvKey(key: string): { valid: boolean; error?: string } {
  if (!key || typeof key !== 'string') {
    return { valid: false, error: 'Variable name cannot be empty.' };
  }

  const trimmed = key.trim();
  if (trimmed.length === 0) {
    return { valid: false, error: 'Variable name cannot be whitespace only.' };
  }

  if (trimmed.length > 256) {
    return { valid: false, error: 'Variable name exceeds maximum length of 256 characters.' };
  }

  if (!ENV_KEY_REGEX.test(trimmed)) {
    return {
      valid: false,
      error: `Variable name "${trimmed}" is invalid. Must start with a letter or underscore and contain only alphanumeric characters and underscores.`
    };
  }

  return { valid: true };
}

/**
 * Validates an optional comment string.
 */
export function validateComment(comment?: string): { valid: boolean; error?: string } {
  if (!comment) {
    return { valid: true };
  }

  if (typeof comment !== 'string') {
    return { valid: false, error: 'Comment must be a string.' };
  }

  if (comment.length > 2000) {
    return { valid: false, error: 'Comment cannot exceed 2000 characters.' };
  }

  return { valid: true };
}

/**
 * Masks a sensitive secret value for safe display.
 * NEVER exposes the real plaintext.
 *
 * @param value The sensitive string
 * @param previewChars Number of visible chars at head/tail for long strings (0 for full mask)
 * @returns Masked representation (e.g. `••••••••••••`)
 */
export function maskSecretValue(value?: string, previewChars: number = 0): string {
  if (value === undefined || value === null) {
    return '';
  }

  if (value.length === 0) {
    return '(empty)';
  }

  if (previewChars <= 0 || value.length <= previewChars * 2 + 4) {
    return '•'.repeat(Math.min(value.length, 16));
  }

  const start = value.slice(0, previewChars);
  const end = value.slice(-previewChars);
  return `${start}${'•'.repeat(8)}${end}`;
}

/**
 * Returns a sanitized copy of an EnvironmentVariable with the plaintext value stripped.
 */
export function sanitizeVariableForDisplay(variable: EnvironmentVariable): EnvironmentVariable {
  return {
    key: variable.key,
    comment: variable.comment,
    line: variable.line,
    isSensitive: variable.isSensitive ?? true,
    tags: variable.tags ? [...variable.tags] : undefined,
    sourceFile: variable.sourceFile
  };
}

/**
 * Sanitizes an array of variables for UI preview or metadata transmission.
 */
export function sanitizeVariablesForDisplay(variables: EnvironmentVariable[]): EnvironmentVariable[] {
  return variables.map(sanitizeVariableForDisplay);
}

/**
 * Checks if a key name suggests sensitive content (API keys, passwords, secrets, tokens).
 */
export function isLikelySensitiveKey(key: string): boolean {
  const upper = key.toUpperCase();
  const sensitiveSubstrings = [
    'SECRET',
    'KEY',
    'PASSWORD',
    'PASSWD',
    'TOKEN',
    'AUTH',
    'CREDENTIAL',
    'PRIVATE',
    'CERT',
    'DATABASE_URL',
    'CONNECTION_STRING',
    'APIKEY',
    'ACCESS_KEY',
    'SIGNING'
  ];

  return sensitiveSubstrings.some(sub => upper.includes(sub));
}
