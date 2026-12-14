import * as crypto from 'crypto';
import {
  EncryptedPayload,
  KeyDerivationMode,
  TransferDecryptedPayload
} from '../types/transfer.js';
import { generateEphemeralKeyPair } from './keyPair.js';

export const GCM_ALGORITHM = 'aes-256-gcm';
export const IV_LENGTH = 16;
export const SALT_LENGTH = 16;
export const PBKDF2_ITERATIONS = 100_000;
export const SCRYPT_N = 1 << 15;
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const HKDF_INFO = 'envshare-transfer-v1';

/**
 * Computes the ECDH shared secret between a private key and a peer public key.
 */
export function computeECDHSharedSecret(privateKeyPem: string, peerPublicKeyPem: string): Buffer {
  try {
    const privKey = crypto.createPrivateKey(privateKeyPem);
    const pubKey = crypto.createPublicKey(peerPublicKeyPem);
    return crypto.diffieHellman({
      privateKey: privKey,
      publicKey: pubKey
    });
  } catch (err) {
    throw new Error('ECDH key agreement failed. Ensure keys are valid ECDH (P-256) keys.');
  }
}

/**
 * Derives a 256-bit symmetric Transfer Encryption Key (TEK) from an ECDH shared secret using HKDF-SHA256 (RFC 5869).
 */
export function deriveTransferKeyFromSharedSecret(
  sharedSecret: Buffer,
  salt: Buffer,
  info: string = HKDF_INFO
): Buffer {
  return Buffer.from(
    crypto.hkdfSync(
      'sha256',
      sharedSecret,
      salt,
      Buffer.from(info, 'utf8'),
      32
    )
  );
}

/**
 * Derives a 256-bit symmetric Transfer Encryption Key (TEK) from a passphrase using PBKDF2-SHA512.
 */
export function deriveTransferKeyFromPassphrase(passphrase: string, salt: Buffer): Buffer {
  return crypto.pbkdf2Sync(
    passphrase,
    salt,
    PBKDF2_ITERATIONS,
    32,
    'sha512'
  );
}

/**
 * Derives a 256-bit passphrase key using scrypt. Legacy PBKDF2 mode remains
 * supported explicitly for decrypting existing transfers.
 */
export function deriveTransferKeyFromPassphraseScrypt(passphrase: string, salt: Buffer): Buffer {
  return crypto.scryptSync(passphrase, salt, 32, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 64 * 1024 * 1024
  });
}

/**
 * Constructs deterministic Associated Authenticated Data (AAD) for AES-256-GCM.
 * Cryptographically binds the ciphertext to the transfer ID, sender, recipient, and expiration.
 */
export function computeAAD(
  transferId: string,
  senderId: string,
  recipientId: string,
  expiresAt: string
): Buffer {
  const canonicalExpiry = new Date(expiresAt).toISOString();
  const aadObj = {
    t: transferId,
    s: senderId,
    r: recipientId,
    exp: canonicalExpiry
  };
  return Buffer.from(JSON.stringify(aadObj), 'utf8');
}

export interface EncryptTransferOptions {
  mode: KeyDerivationMode;
  recipientPublicKeyPem?: string;
  passphrase?: string;
}

/**
 * Encrypts a transfer payload using AES-256-GCM and the specified key derivation method.
 */
export function encryptTransferPayload(
  payload: TransferDecryptedPayload,
  options: EncryptTransferOptions
): EncryptedPayload {
  if (!payload.transferId || !payload.senderId || !payload.recipientId || !payload.expiresAt) {
    throw new Error('Invalid transfer payload: missing required metadata for encryption.');
  }

  const salt = crypto.randomBytes(SALT_LENGTH);
  const iv = crypto.randomBytes(IV_LENGTH);

  let tek: Buffer;
  let ephemeralPublicKeyPem: string | undefined;

  if (options.mode === 'ecdh-hkdf-p256') {
    if (!options.recipientPublicKeyPem) {
      throw new Error('Recipient public key is required for asymmetric ECDH transfer mode.');
    }
    const ephemeralKey = generateEphemeralKeyPair();
    ephemeralPublicKeyPem = ephemeralKey.publicKeyPem;

    const sharedSecret = computeECDHSharedSecret(
      ephemeralKey.privateKeyPem,
      options.recipientPublicKeyPem
    );
    tek = deriveTransferKeyFromSharedSecret(sharedSecret, salt);
  } else if (options.mode === 'pbkdf2-passphrase') {
    if (!options.passphrase || options.passphrase.trim().length === 0) {
      throw new Error('Passphrase is required for passphrase-derived transfer mode.');
    }
    tek = deriveTransferKeyFromPassphrase(options.passphrase, salt);
  } else if (options.mode === 'scrypt-passphrase') {
    if (!options.passphrase || options.passphrase.trim().length < 12) {
      throw new Error('Passphrase must be at least 12 characters for scrypt transfer mode.');
    }
    tek = deriveTransferKeyFromPassphraseScrypt(options.passphrase, salt);
  } else {
    throw new Error(`Unsupported key derivation mode: ${options.mode}`);
  }

  const aad = computeAAD(
    payload.transferId,
    payload.senderId,
    payload.recipientId,
    payload.expiresAt
  );

  const cipher = crypto.createCipheriv(GCM_ALGORITHM, tek, iv);
  cipher.setAAD(aad);

  const plaintextJson = JSON.stringify(payload);
  let ciphertext = cipher.update(plaintextJson, 'utf8', 'hex');
  ciphertext += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');

  return {
    ciphertext,
    iv: iv.toString('hex'),
    authTag,
    salt: salt.toString('hex'),
    ephemeralPublicKeyPem,
    keyDerivationMode: options.mode
  };
}

export interface DecryptTransferContext {
  transferId: string;
  senderId: string;
  recipientId: string;
  expiresAt: string;
}

export interface DecryptTransferCredentials {
  recipientPrivateKeyPem?: string;
  passphrase?: string;
}

/**
 * Decrypts a transfer payload and cryptographically verifies GCM authentication, AAD integrity,
 * recipient identity binding, and expiration.
 */
export function decryptTransferPayload(
  encrypted: EncryptedPayload,
  context: DecryptTransferContext,
  credentials: DecryptTransferCredentials
): TransferDecryptedPayload {
  const salt = Buffer.from(encrypted.salt, 'hex');
  const iv = Buffer.from(encrypted.iv, 'hex');
  const authTag = Buffer.from(encrypted.authTag, 'hex');

  let tek: Buffer;

  if (encrypted.keyDerivationMode === 'ecdh-hkdf-p256') {
    if (!credentials.recipientPrivateKeyPem) {
      throw new Error('Recipient private key is required to decrypt asymmetric ECDH transfer.');
    }
    if (!encrypted.ephemeralPublicKeyPem) {
      throw new Error('Transfer is missing sender ephemeral public key.');
    }

    const sharedSecret = computeECDHSharedSecret(
      credentials.recipientPrivateKeyPem,
      encrypted.ephemeralPublicKeyPem
    );
    tek = deriveTransferKeyFromSharedSecret(sharedSecret, salt);
  } else if (encrypted.keyDerivationMode === 'pbkdf2-passphrase') {
    if (!credentials.passphrase) {
      throw new Error('Passphrase is required to decrypt this transfer.');
    }
    tek = deriveTransferKeyFromPassphrase(credentials.passphrase, salt);
  } else if (encrypted.keyDerivationMode === 'scrypt-passphrase') {
    if (!credentials.passphrase || credentials.passphrase.trim().length < 12) {
      throw new Error('Passphrase must be at least 12 characters for scrypt transfer mode.');
    }
    tek = deriveTransferKeyFromPassphraseScrypt(credentials.passphrase, salt);
  } else {
    throw new Error(`Unsupported key derivation mode: ${encrypted.keyDerivationMode}`);
  }

  const aad = computeAAD(
    context.transferId,
    context.senderId,
    context.recipientId,
    context.expiresAt
  );

  try {
    const decipher = crypto.createDecipheriv(GCM_ALGORITHM, tek, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);

    let decrypted = decipher.update(encrypted.ciphertext, 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    const payload = JSON.parse(decrypted) as TransferDecryptedPayload;

    // Strict validation of decrypted contents against authenticated context
    if (payload.transferId !== context.transferId) {
      throw new Error('Integrity violation: Decrypted transfer ID does not match request context.');
    }
    if (payload.recipientId !== context.recipientId) {
      throw new Error('Recipient mismatch: Transfer was not encrypted for this recipient identifier.');
    }

    // Check expiration timestamp inside the authenticated payload
    const now = new Date();
    const expiryDate = new Date(payload.expiresAt);
    if (now > expiryDate) {
      throw new Error(`Transfer expired at ${payload.expiresAt}. Decryption rejected.`);
    }

    return payload;
  } catch (err: unknown) {
    if (err instanceof Error && err.message.includes('Recipient mismatch')) {
      throw err;
    }
    if (err instanceof Error && err.message.includes('Transfer expired')) {
      throw err;
    }
    throw new Error('Decryption failed. Invalid private key/passphrase, or payload has been tampered with.');
  }
}
