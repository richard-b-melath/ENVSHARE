import * as crypto from 'crypto';
import { UserIdentityKeyPair } from '../types/transfer.js';

export const ECDH_CURVE = 'prime256v1'; // NIST P-256

/**
 * Generates a new ECDH P-256 asymmetric identity keypair.
 * The private key stays strictly on the local device.
 */
export function generateUserKeyPair(userId: string): UserIdentityKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: ECDH_CURVE,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem'
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem'
    }
  });

  const fingerprint = computePublicKeyFingerprint(publicKey);

  return {
    userId,
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    fingerprint,
    createdAt: new Date().toISOString()
  };
}

/**
 * Generates an ephemeral ECDH keypair for one-time transfer key agreement.
 */
export function generateEphemeralKeyPair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: ECDH_CURVE,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem'
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem'
    }
  });

  return {
    publicKeyPem: publicKey,
    privateKeyPem: privateKey
  };
}

/**
 * Computes a standardized SHA-256 fingerprint of a public key.
 */
export function computePublicKeyFingerprint(publicKeyPem: string): string {
  const normalized = publicKeyPem.replace(/\r\n/g, '\n').trim();
  const hash = crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
  return `SHA256:${hash.slice(0, 32)}`;
}

/**
 * Validates that a string is a valid SPKI Public Key PEM.
 */
export function isValidPublicKeyPem(pem: string): boolean {
  if (!pem || typeof pem !== 'string') {
    return false;
  }
  try {
    const key = crypto.createPublicKey(pem);
    return key.asymmetricKeyType === 'ec';
  } catch {
    return false;
  }
}

/**
 * Validates that a string is a valid PKCS8 Private Key PEM.
 */
export function isValidPrivateKeyPem(pem: string): boolean {
  if (!pem || typeof pem !== 'string') {
    return false;
  }
  try {
    const key = crypto.createPrivateKey(pem);
    return key.asymmetricKeyType === 'ec';
  } catch {
    return false;
  }
}
