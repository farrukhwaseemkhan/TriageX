import { apiClient } from './api.ts';

export type RealtimeConnectionState = 'connecting' | 'live' | 'reconnecting' | 'offline';

export interface ThreatRealtimeEvent {
  id: string;
  reason:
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
  displayId?: string;
  status?: string;
  severity?: string | null;
  at: string;
}

export interface RealtimeHandlers {
  onStateChange?: (state: RealtimeConnectionState) => void;
  onThreatEvent?: (event: ThreatRealtimeEvent) => void;
  onReconnect?: () => void;
}

/**
 * Browser SSE client using fetch() streaming so it authenticates identically via
 * HttpOnly cookies and in-memory bearer tokens (never exposing tokens in URLs).
 */
export class RealtimeStreamClient {
  private controller: AbortController | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private stopped = true;
  private attempt = 0;
  private hasConnectedOnce = false;
  private readonly seenIds = new Set<string>();
  private readonly handlers: RealtimeHandlers;

  constructor(handlers: RealtimeHandlers) {
    this.handlers = handlers;
  }

  public start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    this.attempt = 0;
    this.hasConnectedOnce = false;
    void this.connect();
  }

  public stop(): void {
    this.stopped = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.controller) {
      this.controller.abort();
      this.controller = null;
    }
    this.handlers.onStateChange?.('offline');
  }

  private async connect(): Promise<void> {
    if (this.stopped) return;
    this.handlers.onStateChange?.(this.hasConnectedOnce ? 'reconnecting' : 'connecting');

    const controller = new AbortController();
    this.controller = controller;

    try {
      const headers = new Headers();
      headers.set('Accept', 'text/event-stream');
      const token = apiClient.getSessionToken();
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      }

      const res = await fetch('/api/events/stream', {
        method: 'GET',
        headers,
        credentials: 'include',
        cache: 'no-store',
        signal: controller.signal,
      });

      if (!res.ok || !res.body) {
        throw new Error(`Stream unavailable (${res.status})`);
      }

      const wasReconnect = this.hasConnectedOnce;
      this.hasConnectedOnce = true;
      this.attempt = 0;
      this.handlers.onStateChange?.('live');
      if (wasReconnect) {
        this.handlers.onReconnect?.();
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (!this.stopped) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        buffer = this.consumeBuffer(buffer);
      }
    } catch {
      // Handled by reconnect scheduling below
    } finally {
      if (this.controller === controller) {
        this.controller = null;
      }
      if (!this.stopped) {
        this.scheduleReconnect();
      }
    }
  }

  private consumeBuffer(raw: string): string {
    const normalized = raw.replace(/\r\n/g, '\n');
    let boundary = normalized.indexOf('\n\n');
    let remaining = normalized;

    while (boundary !== -1) {
      const block = remaining.slice(0, boundary);
      remaining = remaining.slice(boundary + 2);
      this.dispatchBlock(block);
      boundary = remaining.indexOf('\n\n');
    }
    return remaining;
  }

  private dispatchBlock(block: string): void {
    const trimmed = block.trim();
    if (!trimmed || trimmed.startsWith(':')) return;

    let eventName = 'message';
    const dataLines: string[] = [];

    for (const line of trimmed.split('\n')) {
      if (line.startsWith(':')) continue;
      if (line.startsWith('event:')) {
        eventName = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      }
    }

    if (eventName !== 'threat_updated' || dataLines.length === 0) return;

    try {
      const parsed = JSON.parse(dataLines.join('\n')) as ThreatRealtimeEvent;
      if (!parsed || typeof parsed.id !== 'string') return;
      // Idempotency guard against duplicate events across reconnect races
      if (this.seenIds.has(parsed.id)) return;
      this.seenIds.add(parsed.id);
      if (this.seenIds.size > 200) {
        const oldest = this.seenIds.values().next().value;
        if (oldest) this.seenIds.delete(oldest);
      }
      this.handlers.onThreatEvent?.(parsed);
    } catch {
      // Ignore malformed SSE payload
    }
  }

  private scheduleReconnect(): void {
    if (this.stopped) return;
    this.handlers.onStateChange?.('reconnecting');
    const delayMs = Math.min(15_000, 1000 * Math.pow(2, this.attempt));
    this.attempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      void this.connect();
    }, delayMs);
  }
}

export function formatRealtimeEventLabel(event: ThreatRealtimeEvent): string {
  const ref = event.displayId ? ` ${event.displayId}` : '';
  switch (event.reason) {
    case 'incident_created':
      return `New threat${ref} added`;
    case 'external_alert':
      return `New alert${ref} ingested`;
    case 'incident_resolved':
      return `Threat${ref} marked resolved`;
    case 'incident_closed':
      return `Threat${ref} closed`;
    case 'incident_reopened':
      return `Threat${ref} reopened`;
    case 'incident_rejected':
      return `Report${ref} rejected`;
    case 'incident_triaged':
      return `Threat${ref} triaged${event.severity ? ` (${event.severity})` : ''}`;
    case 'incident_assigned':
      return `Threat${ref} assigned`;
    case 'incident_transitioned':
      return `Threat${ref} moved to ${event.status ?? 'next stage'}`;
    case 'action_updated':
      return `Response action updated${ref ? ` on${ref}` : ''}`;
    case 'escalation_ack':
      return `Escalation acknowledged${ref ? ` on${ref}` : ''}`;
    default:
      return 'Dashboard updated';
  }
}
