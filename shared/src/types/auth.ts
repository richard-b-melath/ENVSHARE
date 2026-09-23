/**
 * Authentication and User Identity Types for EnvShare Phase 2.1.
 */

export interface AuthUser {
  userId: string;
  email: string;
  name: string;
  emailVerified: boolean;
  encryptionPublicKey?: string;
  encryptionKeyFingerprint?: string;
  createdAt: string;
}

export interface AuthSession {
  user: AuthUser;
  accessToken: string;
  tokenType: string;
}

export interface RequestOtpResponse {
  message: string;
  email: string;
  expiresInMinutes: number;
  isExistingUser?: boolean;
}

export interface UpdateNameRequest {
  name: string;
}

export interface UserSearchResult {
  userId: string;
  name: string;
  email: string;
  encryptionPublicKey?: string;
  encryptionKeyFingerprint?: string;
}
