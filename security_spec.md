# Security Specification — AegisDesk CIMS Firestore Rules

## 1. Data Invariants
1. **Default-Deny Baseline**: Every unmapped path under `/databases/{database}/documents` is denied for all reads and writes.
2. **Verified Identity Requirement**: Write and owner-read operations require `request.auth != null` and `request.auth.token.email_verified == true`.
3. **Zero Privilege Escalation**: Self-registration under `/users/{userId}` only allows `role == 'employee'`. `/admins/{userId}` is read-only for clients (`allow write: if false`).
4. **Zero PII Exposure**: Personal contact details (phone/email) are never stored in `/users/{userId}` or exposed to non-owners. List queries on `/users`, `/users/{userId}/private`, `/user_preferences`, and `/admins` are explicitly denied (`allow list: if false`).
5. **Master Gate & Immutability**: Subcollection `/users/{userId}/private/{docId}` requires the parent `/users/{userId}` document to exist. `uid`, `ownerId`, and `createdAt` are immutable once written.
6. **Temporal Integrity**: `createdAt == request.time` on creation; `updatedAt == request.time` on creation and update.
7. **Terminal State Locking**: Once a `SecurityNote` reaches `status == 'archived'`, subsequent updates by non-admins are denied.
8. **Secure List Queries**: `allow list` on `/security_notes` enforces `resource.data.ownerId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated read/write attempt to `/users/uid1`.
2. Unverified email (`email_verified: false`) attempt to create `/security_notes/note1`.
3. Cross-user identity spoofing (`ownerId: 'victim_uid'` while authenticated as `'attacker_uid'`).
4. Self-assigned admin role (`role: 'system_admin'`) during `/users/{userId}` creation.
5. Direct write attempt to `/admins/{userId}` to mint admin rights.
6. Shadow field injection (`isVerified: true` extra key) on `create` or `update`.
7. Malformed or oversized path ID (`noteId` > 128 chars or containing invalid symbols `$`, `.`, spaces).
8. Missing parent relational sync: creating `/users/{userId}/private/contact` when `/users/{userId}` does not exist.
9. Client-spoofed timestamp (`createdAt` or `updatedAt` != `request.time`).
10. Unbounded/oversized string or array injection (`tags.size() == 6` or `title.size() > 120` or `body.size() > 2000`).
11. Mutating an immutable field (`ownerId` or `createdAt`) or modifying a terminal `'archived'` `SecurityNote`.
12. Blanket query scraping (`collection('security_notes')` without `where('ownerId', '==', uid)` or `collection('users')` list).
