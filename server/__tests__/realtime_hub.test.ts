import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { describe, it } from 'node:test';
import type { Request, Response } from 'express';
import { RealtimeEventHub } from '../realtime.ts';

function makeMockStream() {
  const req = new EventEmitter() as unknown as Request;
  const resEmitter = new EventEmitter();
  const chunks: string[] = [];
  const headers: Record<string, string> = {};
  const res = Object.assign(resEmitter, {
    statusCode: 0,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    setHeader(k: string, v: string) {
      headers[k.toLowerCase()] = v;
    },
    flushHeaders() {},
    write(chunk: string) {
      chunks.push(chunk);
      return true;
    },
  }) as unknown as Response;
  return { req, res, chunks, headers };
}

describe('RealtimeEventHub (live dashboard graph stream)', () => {
  it('streams incident_created and incident_resolved events to operational roles while isolating pure system_admin', () => {
    const hub = new RealtimeEventHub(60_000);
    const analyst = makeMockStream();
    const sysAdmin = makeMockStream();

    hub.attach(analyst.req, analyst.res, 'user-analyst', ['security_analyst']);
    hub.attach(sysAdmin.req, sysAdmin.res, 'user-admin', ['system_admin']);

    assert.equal(analyst.headers['content-type'], 'text/event-stream; charset=utf-8');
    assert.equal(hub.connectedCount, 2);

    hub.broadcastThreatUpdate({
      reason: 'incident_created',
      displayId: 'INC-2026-000099',
      status: 'reported',
      severity: 'high',
    });
    hub.broadcastThreatUpdate({
      reason: 'incident_resolved',
      displayId: 'INC-2026-000099',
      status: 'resolved',
      severity: 'high',
    });

    const analystStream = analyst.chunks.join('');
    assert.match(analystStream, /event: connected/);
    assert.match(analystStream, /"reason":"incident_created"/);
    assert.match(analystStream, /"reason":"incident_resolved"/);
    assert.match(analystStream, /"displayId":"INC-2026-000099"/);

    const adminStream = sysAdmin.chunks.join('');
    assert.match(adminStream, /event: connected/);
    assert.doesNotMatch(adminStream, /incident_created/);
    assert.doesNotMatch(adminStream, /incident_resolved/);

    analyst.req.emit('close');
    assert.equal(hub.connectedCount, 1);

    hub.closeAll();
    assert.equal(hub.connectedCount, 0);
  });
});
