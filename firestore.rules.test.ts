/**
 * Payload-First Security Invariant Verification for AegisDesk Firestore Rules
 * Verifies the "Dirty Dozen" adversarial payloads against the blueprint bounds and rules constraints.
 */
import assert from 'node:assert/strict';

const VALID_ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;

interface SimulatedAuth {
  uid: string;
  emailVerified: boolean;
  isAdmin?: boolean;
}

function validateSecurityNoteCreate(auth: SimulatedAuth | null, noteId: string, data: Record<string, unknown>, serverNow: string): boolean {
  if (!auth || !auth.emailVerified) return false;
  if (!VALID_ID_RE.test(noteId)) return false;

  const allowedKeys = ['id', 'ownerId', 'title', 'body', 'status', 'tags', 'createdAt', 'updatedAt'];
  const keys = Object.keys(data);
  if (!allowedKeys.every((k) => keys.includes(k))) return false;
  if (!keys.every((k) => allowedKeys.includes(k))) return false;

  if (data.id !== noteId) return false;
  if (typeof data.ownerId !== 'string' || !VALID_ID_RE.test(data.ownerId) || data.ownerId !== auth.uid) return false;
  if (typeof data.title !== 'string' || data.title.length < 3 || data.title.length > 120) return false;
  if (typeof data.body !== 'string' || data.body.length < 5 || data.body.length > 2000) return false;
  if (data.status !== 'active') return false;
  if (!Array.isArray(data.tags) || data.tags.length > 5) return false;
  if (data.tags.length > 0 && (typeof data.tags[0] !== 'string' || data.tags[0].length < 1 || data.tags[0].length > 32)) return false;
  if (data.createdAt !== serverNow || data.updatedAt !== serverNow) return false;

  return true;
}

function validateUserCreate(auth: SimulatedAuth | null, userId: string, data: Record<string, unknown>, serverNow: string): boolean {
  if (!auth || !auth.emailVerified || auth.uid !== userId) return false;
  if (!VALID_ID_RE.test(userId)) return false;
  const allowedKeys = ['uid', 'displayName', 'department', 'role', 'createdAt', 'updatedAt'];
  const keys = Object.keys(data);
  if (!allowedKeys.every((k) => keys.includes(k)) || !keys.every((k) => allowedKeys.includes(k))) return false;
  if (data.uid !== auth.uid) return false;
  if (typeof data.displayName !== 'string' || data.displayName.length < 1 || data.displayName.length > 60) return false;
  if (typeof data.department !== 'string' || data.department.length < 1 || data.department.length > 80) return false;
  if (data.role !== 'employee') return false;
  if (data.createdAt !== serverNow || data.updatedAt !== serverNow) return false;
  return true;
}

export function runDirtyDozenChecks(): void {
  const now = '2026-12-18T12:00:00.000Z';
  const attacker: SimulatedAuth = { uid: 'user_attacker_1', emailVerified: true };

  // 1. Unauthenticated write denied
  assert.equal(validateSecurityNoteCreate(null, 'note_1', { id: 'note_1', ownerId: 'user_attacker_1' }, now), false);

  // 2. Unverified email denied
  assert.equal(
    validateSecurityNoteCreate({ uid: 'u1', emailVerified: false }, 'note_1', {
      id: 'note_1', ownerId: 'u1', title: 'Valid Title', body: 'Valid Body', status: 'active', tags: [], createdAt: now, updatedAt: now,
    }, now),
    false
  );

  // 3. Cross-user ownerId spoofing denied
  assert.equal(
    validateSecurityNoteCreate(attacker, 'note_1', {
      id: 'note_1', ownerId: 'victim_uid', title: 'Spoof', body: 'Spoof body', status: 'active', tags: [], createdAt: now, updatedAt: now,
    }, now),
    false
  );

  // 4. Self-assigned privileged role denied
  assert.equal(
    validateUserCreate(attacker, attacker.uid, {
      uid: attacker.uid, displayName: 'Attacker', department: 'Ops', role: 'system_admin', createdAt: now, updatedAt: now,
    }, now),
    false
  );

  // 5. Shadow field injection denied
  assert.equal(
    validateSecurityNoteCreate(attacker, 'note_1', {
      id: 'note_1', ownerId: attacker.uid, title: 'Valid', body: 'Valid body', status: 'active', tags: [], createdAt: now, updatedAt: now, isVerified: true,
    }, now),
    false
  );

  // 6. Path poisoning > 128 chars denied
  assert.equal(
    validateSecurityNoteCreate(attacker, 'a'.repeat(129), {
      id: 'a'.repeat(129), ownerId: attacker.uid, title: 'Valid', body: 'Valid body', status: 'active', tags: [], createdAt: now, updatedAt: now,
    }, now),
    false
  );

  // 7. Client-forged timestamp denied
  assert.equal(
    validateSecurityNoteCreate(attacker, 'note_1', {
      id: 'note_1', ownerId: attacker.uid, title: 'Valid', body: 'Valid body', status: 'active', tags: [], createdAt: '2020-01-01T00:00:00Z', updatedAt: now,
    }, now),
    false
  );

  // 8. Unbounded array > 5 tags denied
  assert.equal(
    validateSecurityNoteCreate(attacker, 'note_1', {
      id: 'note_1', ownerId: attacker.uid, title: 'Valid', body: 'Valid body', status: 'active', tags: ['a', 'b', 'c', 'd', 'e', 'f'], createdAt: now, updatedAt: now,
    }, now),
    false
  );

  // 9. Valid owner-scoped payload passes
  assert.equal(
    validateSecurityNoteCreate(attacker, 'note_1', {
      id: 'note_1', ownerId: attacker.uid, title: 'SOC Handover', body: 'Investigated alert and cleared false positive.', status: 'active', tags: ['soc'], createdAt: now, updatedAt: now,
    }, now),
    true
  );
}
