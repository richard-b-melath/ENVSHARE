/**
 * Core domain models and interfaces for EnvShare.
 *
 * Design Invariant:
 * Secret values MUST NOT be included in audit logs, telemetry, metadata models,
 * or transmitted across trust boundaries without cryptographic encapsulation.
 */

/**
 * Represents a single parsed environment variable from a local .env file.
 */
export interface EnvironmentVariable {
  /** The environment variable name (e.g. `DATABASE_URL`, `PORT`) */
  key: string;

  /**
   * The variable's plaintext value (optional, kept strictly in local memory).
   * Masked or omitted during preview and sharing metadata.
   */
  value?: string;

  /** Developer context, notes, or usage instructions for this variable */
  comment?: string;

  /** Line number in the source file (1-indexed), if parsed from a file */
  line?: number;

  /** Whether the variable is flagged as a secret/sensitive credential */
  isSensitive?: boolean;

  /** Optional categorization tags (e.g. 'database', 'auth', 'analytics') */
  tags?: string[];

  /** Source file path relative to workspace or absolute */
  sourceFile?: string;
}

/**
 * Non-sensitive metadata describing a stored or shared secret.
 * Safe to log, transmit, and persist in metadata databases.
 */
export interface SecretMetadata {
  /** Unique identifier for the secret record */
  id: string;

  /** The environment variable key name */
  key: string;

  /** Developer context or description */
  comment?: string;

  /** Associated project ID */
  projectId?: string;

  /** Associated environment ID (e.g., 'dev', 'staging', 'prod') */
  environmentId?: string;

  /** Incremental version number of the secret value */
  version: number;

  /** SHA-256 fingerprint/digest of the encrypted payload or masked secret for integrity verification */
  fingerprint?: string;

  /** Byte size of the secret value */
  sizeBytes?: number;

  /** ISO 8601 timestamp of creation */
  createdAt: string;

  /** ISO 8601 timestamp of last update */
  updatedAt: string;

  /** User ID of the secret owner/author */
  createdBy?: string;
}

/**
 * A project container grouping environments and variables.
 */
export interface Project {
  /** Unique project ID */
  id: string;

  /** Human-readable project name */
  name: string;

  /** Project description or repository URL */
  description?: string;

  /** Organization ID if belonging to an enterprise org */
  organizationId?: string;

  /** Available environments for this project */
  environments?: Environment[];

  /** ISO 8601 timestamp */
  createdAt: string;

  /** ISO 8601 timestamp */
  updatedAt: string;
}

/**
 * An environment within a project (e.g. development, staging, production).
 */
export interface Environment {
  /** Unique environment ID */
  id: string;

  /** Associated project ID */
  projectId: string;

  /** Name of the environment */
  name: string;

  /** Slug identifier (e.g. 'development', 'staging', 'production') */
  slug: string;

  /** Optional description */
  description?: string;

  /** ISO 8601 timestamp */
  createdAt: string;
}

/**
 * Status of a share transaction.
 */
export type ShareStatus = 'pending' | 'accepted' | 'rejected' | 'revoked' | 'expired';

/**
 * Recipient type for variable sharing.
 */
export type RecipientType = 'user' | 'group' | 'team';

/**
 * Represents a secure share transaction between a developer and recipients.
 */
export interface Share {
  /** Unique share transaction ID */
  id: string;

  /** User ID of the sender */
  senderUserId: string;

  /** Recipient identifier (user ID or group ID) */
  recipientId: string;

  /** Type of recipient */
  recipientType: RecipientType;

  /** Associated project ID */
  projectId?: string;

  /** Non-sensitive metadata list for the shared variables */
  variableMetadata: SecretMetadata[];

  /** Pointer ID to the encrypted payload stored in Zero-Knowledge transfer relay */
  encryptedPayloadId?: string;

  /** Current share status */
  status: ShareStatus;

  /** Optional expiration timestamp (ISO 8601) */
  expiresAt?: string;

  /** ISO 8601 timestamp */
  createdAt: string;

  /** ISO 8601 timestamp of status resolution */
  resolvedAt?: string;
}

/**
 * Recipient information and approval status for a share.
 */
export interface ShareRecipient {
  /** Unique recipient record ID */
  id: string;

  /** Share ID reference */
  shareId: string;

  /** Recipient user ID */
  recipientUserId: string;

  /** Recipient email or handle */
  recipientIdentifier: string;

  /** Recipient status */
  status: ShareStatus;

  /** ISO 8601 timestamp of acceptance */
  acceptedAt?: string;

  /** ISO 8601 timestamp of rejection */
  rejectedAt?: string;
}

/**
 * Status of an access request.
 */
export type AccessRequestStatus = 'pending' | 'approved' | 'rejected' | 'cancelled';

/**
 * A request from one developer asking another for specific environment variables.
 */
export interface AccessRequest {
  /** Unique request ID */
  id: string;

  /** Requester user ID */
  requesterUserId: string;

  /** Requester display name or email */
  requesterName?: string;

  /** Target developer user ID or email */
  targetUserId: string;

  /** Target project ID */
  projectId?: string;

  /** List of variable keys requested (e.g. `['STRIPE_SECRET_KEY', 'AWS_REGION']`) */
  requestedKeys: string[];

  /** Reason or context why these variables are needed */
  reason: string;

  /** Request status */
  status: AccessRequestStatus;

  /** ISO 8601 timestamp */
  createdAt: string;

  /** ISO 8601 timestamp of response */
  resolvedAt?: string;
}

/**
 * Status of an AI secret request.
 */
export type AISecretRequestStatus = 'pending' | 'approved' | 'rejected' | 'ignored';

/**
 * Represents an environment variable request emitted by an AI coding agent.
 * MUST require explicit developer human-in-the-loop approval.
 */
export interface AISecretRequest {
  /** Unique request ID */
  id: string;

  /** Unique identifier of the AI agent / tool */
  agentId: string;

  /** Human-readable agent name (e.g. 'Claude Assistant', 'Copilot', 'Cline') */
  agentName: string;

  /** The environment variable key requested by the AI */
  key: string;

  /** Explanation given by the AI agent for why this variable is required */
  reason: string;

  /** Target file where the variable is to be injected (e.g. '.env', '.env.local') */
  targetEnvPath: string;

  /** Current approval status */
  status: AISecretRequestStatus;

  /** ISO 8601 timestamp */
  requestedAt: string;

  /** ISO 8601 timestamp of user decision */
  decidedAt?: string;
}

/**
 * Classification of actors in audit events.
 */
export type AuditActorType = 'user' | 'ai_agent' | 'system';

/**
 * Actions tracked in audit logs.
 */
export type AuditAction =
  | 'secret.created'
  | 'secret.updated'
  | 'secret.deleted'
  | 'secret.viewed_metadata'
  | 'share.created'
  | 'share.accepted'
  | 'share.rejected'
  | 'share.revoked'
  | 'transfer.created'
  | 'transfer.delivered'
  | 'transfer.accepted'
  | 'transfer.rejected'
  | 'transfer.expired'
  | 'transfer.revoked'
  | 'access_request.created'
  | 'access_request.approved'
  | 'access_request.rejected'
  | 'ai_request.received'
  | 'ai_request.approved'
  | 'ai_request.rejected';

/**
 * Sanitized audit event for compliance and activity tracking.
 * Invariant: NEVER contains plaintext secret values in `metadata`.
 */
export interface AuditEvent {
  /** Unique event ID (UUID) */
  id: string;

  /** ISO 8601 timestamp */
  timestamp: string;

  /** Actor identifier (User ID or Agent ID) */
  actorId: string;

  /** Type of actor */
  actorType: AuditActorType;

  /** Action performed */
  action: AuditAction;

  /** Resource category (e.g., 'secret', 'share', 'access_request', 'ai_request', 'transfer') */
  resourceType: 'secret' | 'share' | 'access_request' | 'ai_request' | 'project' | 'transfer';

  /** Identifier of the target resource */
  resourceId: string;

  /** Additional sanitized context (e.g. variable key name, recipient ID, project ID) */
  metadata?: Record<string, string | number | boolean | null>;

  /** Execution result */
  status: 'success' | 'failure' | 'denied';
}
