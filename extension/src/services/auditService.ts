import * as vscode from 'vscode';
import * as crypto from 'crypto';
import { AuditEvent, AuditAction, AuditActorType } from '@envshare/shared';

export class AuditService {
  private readonly events: AuditEvent[] = [];
  private readonly outputChannel: vscode.OutputChannel;

  constructor() {
    this.outputChannel = vscode.window.createOutputChannel('EnvShare Audit Log');
  }

  /**
   * Logs a sanitized audit event.
   * INVARIANT: The metadata object MUST NOT contain any plaintext secret values.
   */
  public logEvent(
    action: AuditAction,
    resourceType: AuditEvent['resourceType'],
    resourceId: string,
    options: {
      actorId?: string;
      actorType?: AuditActorType;
      status?: 'success' | 'failure' | 'denied';
      metadata?: Record<string, string | number | boolean | null>;
    } = {}
  ): AuditEvent {
    const event: AuditEvent = {
      id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      actorId: options.actorId || 'current_user',
      actorType: options.actorType || 'user',
      action,
      resourceType,
      resourceId,
      metadata: options.metadata ? { ...options.metadata } : undefined,
      status: options.status || 'success'
    };

    this.events.push(event);

    const logLine = `[AUDIT] ${event.timestamp} | ${event.actorType}:${event.actorId} -> ${event.action} on ${event.resourceType}:${event.resourceId} [${event.status.toUpperCase()}] ${event.metadata ? JSON.stringify(event.metadata) : ''}`;
    this.outputChannel.appendLine(logLine);

    return event;
  }

  public getEvents(): AuditEvent[] {
    return [...this.events];
  }

  public showLog(): void {
    this.outputChannel.show(true);
  }

  public dispose(): void {
    this.outputChannel.dispose();
  }
}
