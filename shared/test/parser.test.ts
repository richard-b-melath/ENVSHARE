import { describe, it } from 'node:test';
import assert from 'node:assert';
import { parseEnv, serializeEnv } from '../src/parser/envParser.js';

describe('EnvParser', () => {
  it('should parse basic KEY=VALUE pairs', () => {
    const raw = `
PORT=3000
HOST=localhost
DATABASE_NAME=mydb
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.variables.length, 3);
    assert.strictEqual(result.entries['PORT'], '3000');
    assert.strictEqual(result.entries['HOST'], 'localhost');
    assert.strictEqual(result.entries['DATABASE_NAME'], 'mydb');
  });

  it('should handle export keyword prefixes', () => {
    const raw = `
export API_KEY=abcdef12345
export    SECRET_KEY=supersecret
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.variables.length, 2);
    assert.strictEqual(result.entries['API_KEY'], 'abcdef12345');
    assert.strictEqual(result.entries['SECRET_KEY'], 'supersecret');
  });

  it('should parse single quoted values without escape expansion', () => {
    const raw = `
SINGLE_QUOTED='hello\\nworld'
WITH_SPACES=' value with spaces '
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.entries['SINGLE_QUOTED'], 'hello\\nworld');
    assert.strictEqual(result.entries['WITH_SPACES'], ' value with spaces ');
  });

  it('should parse double quoted values with escape sequences', () => {
    const raw = `
GREETING="Hello\\nWorld\\t!"
QUOTES="He said \\"hello\\""
BACKSLASH="C:\\\\path\\\\to\\\\dir"
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.entries['GREETING'], 'Hello\nWorld\t!');
    assert.strictEqual(result.entries['QUOTES'], 'He said "hello"');
    assert.strictEqual(result.entries['BACKSLASH'], 'C:\\path\\to\\dir');
  });

  it('should parse multiline values in quotes', () => {
    const raw = `
PRIVATE_KEY="-----BEGIN CERTIFICATE-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A
-----END CERTIFICATE-----"
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.variables.length, 1);
    assert.ok(result.entries['PRIVATE_KEY'].includes('BEGIN CERTIFICATE'));
    assert.ok(result.entries['PRIVATE_KEY'].includes('END CERTIFICATE'));
  });

  it('should associate preceding comments and inline comments with variables', () => {
    const raw = `
# PostgreSQL connection string
# Used by the backend service
DATABASE_URL=postgres://user:pass@localhost:5432/db # Primary DB

# Application Port
PORT=8080
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.variables.length, 2);

    const dbVar = result.variables.find(v => v.key === 'DATABASE_URL');
    assert.ok(dbVar);
    assert.ok(dbVar.comment?.includes('PostgreSQL connection string'));
    assert.ok(dbVar.comment?.includes('Used by the backend service'));
    assert.ok(dbVar.comment?.includes('Primary DB'));

    const portVar = result.variables.find(v => v.key === 'PORT');
    assert.ok(portVar);
    assert.strictEqual(portVar.comment, 'Application Port');
  });

  it('should handle unquoted values with inline comments', () => {
    const raw = `
TIMEOUT=5000 # Request timeout in ms
DEBUG=true # Enable debug logging
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.entries['TIMEOUT'], '5000');
    assert.strictEqual(result.entries['DEBUG'], 'true');
    assert.strictEqual(result.variables[0].comment, 'Request timeout in ms');
    assert.strictEqual(result.variables[1].comment, 'Enable debug logging');
  });

  it('should accurately detect sensitive keys', () => {
    const raw = `
PUBLIC_URL=https://example.com
AWS_SECRET_ACCESS_KEY=abcd1234efgh
STRIPE_API_KEY=sk_test_12345
USER_PASSWORD=mypassword
APP_NAME=EnvShare
`;
    const result = parseEnv(raw);
    const secretVar = result.variables.find(v => v.key === 'AWS_SECRET_ACCESS_KEY');
    const stripeVar = result.variables.find(v => v.key === 'STRIPE_API_KEY');
    const pwdVar = result.variables.find(v => v.key === 'USER_PASSWORD');
    const appVar = result.variables.find(v => v.key === 'APP_NAME');

    assert.strictEqual(secretVar?.isSensitive, true);
    assert.strictEqual(stripeVar?.isSensitive, true);
    assert.strictEqual(pwdVar?.isSensitive, true);
    assert.strictEqual(appVar?.isSensitive, false);
  });

  it('should serialize variables back to .env format preserving comments and quotes', () => {
    const vars = [
      {
        key: 'DATABASE_URL',
        value: 'postgres://localhost:5432/mydb',
        comment: 'Main database'
      },
      {
        key: 'MULTILINE',
        value: 'line1\nline2'
      },
      {
        key: 'SIMPLE',
        value: 'simplevalue'
      }
    ];

    const serialized = serializeEnv(vars);
    const parsedBack = parseEnv(serialized);

    assert.strictEqual(parsedBack.entries['DATABASE_URL'], 'postgres://localhost:5432/mydb');
    assert.strictEqual(parsedBack.entries['MULTILINE'], 'line1\nline2');
    assert.strictEqual(parsedBack.entries['SIMPLE'], 'simplevalue');
    assert.strictEqual(parsedBack.variables[0].comment, 'Main database');
  });

  it('should handle empty or malformed input gracefully without crashing', () => {
    const raw = `
# Just a comment
   
invalid_line_without_equals
=no_key
`;
    const result = parseEnv(raw);
    assert.strictEqual(result.variables.length, 0);
    assert.ok(result.warnings.length >= 2);
  });
});
