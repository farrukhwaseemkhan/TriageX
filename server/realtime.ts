import crypto from 'node:crypto';
import type { Request, Response } from 'express';
import type { RoleName } from '../src/shared/types.ts';

export type ThreatRealtimeReason =
  | 'incident_created'
  | 'incident_triaged'
  | 'incident_assigned'
  | 'incident_rejected'
  | 'incident_transitioned'
  | 'incident_resolved'
  | 'incident_closed'
  | 'incident_reopened'
  | 'external_alert'
  | 'action_updated'
  | 'escalation_ack';

export interface ThreatRealtimeEvent {
  id: string;
  reason: ThreatRealtimeReason;
  displayId?: string;
  status?: string;
  severity?: string | null;
  at: string;
}

interface StreamClient {
  id: string;
  userId: string;
  roles: RoleName[];
  res: Response;
  heartbeat: ReturnType<typeof setInterval>;
}

/**
 * Server-authoritative Server-Sent Events (SSE) broker for live dashboard updates.
 * Sends only non-sensitive metadata (no reporter identity, descriptions, or notes)
 * and strictly isolates pure system_admin sessions from incident/threat events (BR-24).
 */
export class RealtimeEventHub {
  private readonly clients = new Map<string, StreamClient>();
  private readonly heartbeatMs: number;

  constructor(heartbeatMs = 25_000) {
    this.heartbeatMs = heartbeatMs;
  }

  public get connectedCount(): number {
    return this.clients.size;
  }

  public attach(req: Request, res: Response, userId: string, roles: RoleName[]): void {
    const clientId = crypto.randomUUID();

    res.status(200);
    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    if (typeof res.flushHeaders === 'function') {
      res.flushHeaders();
    }

    const heartbeat = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        this.detach(clientId);
      }
    }, this.heartbeatMs);

    const client: StreamClient = { id: clientId, userId, roles, res, heartbeat };
    this.clients.set(clientId, client);

    this.writeEvent(res, 'connected', {
      clientId,
      at: new Date().toISOString(),
    });

    const cleanup = () => this.detach(clientId);
    req.on('close', cleanup);
    req.on('aborted', cleanup);
    res.on('close', cleanup);
  }

  public detach(clientId: string): void {
    const client = this.clients.get(clientId);
    if (!client) return;
    clearInterval(client.heartbeat);
    this.clients.delete(clientId);
  }

  /**
   * Broadcasts a threat/incident change signal to eligible connected sessions.
   * Pure system_admin sessions never receive incident/threat events.
   */
  public broadcastThreatUpdate(input: Omit<ThreatRealtimeEvent, 'id' | 'at'> & { at?: string }): void {
    if (this.clients.size === 0) return;

    const event: ThreatRealtimeEvent = {
      id: crypto.randomUUID(),
      reason: input.reason,
      displayId: input.displayId,
      status: input.status,
      severity: input.severity ?? null,
      at: input.at ?? new Date().toISOString(),
    };

    for (const [id, client] of this.clients.entries()) {
      const isPureSysAdmin = client.roles.length === 1 && client.roles[0] === 'system_admin';
      if (isPureSysAdmin) continue;
      try {
        this.writeEvent(client.res, 'threat_updated', event);
      } catch {
        this.detach(id);
      }
    }
  }

  public closeAll(): void {
    for (const id of Array.from(this.clients.keys())) {
      this.detach(id);
    }
  }

  private writeEvent(res: Response, eventName: string, payload: unknown): void {
    res.write(`event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
  }
}

export const defaultRealtimeHub = new RealtimeEventHub();
