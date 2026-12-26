import crypto from 'node:crypto';

export interface EncryptedEnvelope {
  v: 1;
  keyId: string;
  wrappedDek: string;
  dekNonce: string;
  dekTag: string;
  nonce: string;
  tag: string;
  ciphertext: string;
  aad: string;
}

const KEY_RING = new Map<string, Buffer>();
let activeKeyId = 'kek-v1';

function initDefaultKeyRing(): void {
  if (KEY_RING.size > 0) return;
  const envKey = process.env.CIMS_MASTER_KEY;
  if (envKey && /^[0-9a-f]{64}$/i.test(envKey.trim())) {
    KEY_RING.set('kek-v1', Buffer.from(envKey.trim(), 'hex'));
  } else {
    // Ephemeral in-memory key for synthetic demo when no KMS/Vault env var is configured.
    // Never hardcoded in source control and never written to the database.
    KEY_RING.set('kek-v1', crypto.randomBytes(32));
  }
}

export function registerMasterKey(keyId: string, keyBytes: Buffer): void {
  initDefaultKeyRing();
  if (keyBytes.length !== 32) {
    throw new Error('Master key must be exactly 32 bytes (256 bits).');
  }
  KEY_RING.set(keyId, Buffer.from(keyBytes));
  activeKeyId = keyId;
}

export function getActiveKeyId(): string {
  initDefaultKeyRing();
  return activeKeyId;
}

export function getRegisteredKeyIds(): string[] {
  initDefaultKeyRing();
  return [...KEY_RING.keys()];
}

export function resetKeyRingForTests(keyId: string, keyBytes: Buffer): void {
  KEY_RING.clear();
  if (keyBytes.length !== 32) {
    throw new Error('Master key must be exactly 32 bytes.');
  }
  KEY_RING.set(keyId, Buffer.from(keyBytes));
  activeKeyId = keyId;
}

function buildAad(tableName: string, rowId: string, columnName: string): string {
  return `${tableName}:${rowId}:${columnName}`;
}

/**
 * Envelope encryption using AES-256-GCM:
 * - Each record/column gets a unique 256-bit DEK and unique 96-bit nonce.
 * - The DEK is wrapped by the active KEK (key-encryption key).
 * - Associated data binds ciphertext to (table, row, column) to prevent ciphertext swapping.
 */
export function encryptField(
  plaintext: string,
  binding: { table: string; rowId: string; column: string },
  keyIdOverride?: string
): EncryptedEnvelope {
  initDefaultKeyRing();
  const keyId = keyIdOverride ?? activeKeyId;
  const kek = KEY_RING.get(keyId);
  if (!kek) throw new Error('Encryption key unavailable.');

  const aad = buildAad(binding.table, binding.rowId, binding.column);
  const dek = crypto.randomBytes(32);

  // Wrap DEK with KEK
  const dekNonce = crypto.randomBytes(12);
  const dekCipher = crypto.createCipheriv('aes-256-gcm', kek, dekNonce);
  dekCipher.setAAD(Buffer.from(`dek:${keyId}:${aad}`, 'utf8'));
  const wrappedDek = Buffer.concat([dekCipher.update(dek), dekCipher.final()]);
  const dekTag = dekCipher.getAuthTag();

  // Encrypt plaintext with DEK
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', dek, nonce);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final()]);
  const tag = cipher.getAuthTag();

  // Zero DEK buffer after use
  dek.fill(0);

  return {
    v: 1,
    keyId,
    wrappedDek: wrappedDek.toString('base64'),
    dekNonce: dekNonce.toString('base64'),
    dekTag: dekTag.toString('base64'),
    nonce: nonce.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: ciphertext.toString('base64'),
    aad,
  };
}

export function decryptField(
  envelope: EncryptedEnvelope,
  binding: { table: string; rowId: string; column: string }
): string {
  initDefaultKeyRing();
  const expectedAad = buildAad(binding.table, binding.rowId, binding.column);
  if (envelope.aad !== expectedAad) {
    throw new Error('Encrypted field binding mismatch.');
  }
  const kek = KEY_RING.get(envelope.keyId);
  if (!kek) {
    throw new Error('Required encryption key is unavailable or revoked.');
  }

  const dekDecipher = crypto.createDecipheriv(
    'aes-256-gcm',
    kek,
    Buffer.from(envelope.dekNonce, 'base64')
  );
  dekDecipher.setAAD(Buffer.from(`dek:${envelope.keyId}:${expectedAad}`, 'utf8'));
  dekDecipher.setAuthTag(Buffer.from(envelope.dekTag, 'base64'));
  const dek = Buffer.concat([
    dekDecipher.update(Buffer.from(envelope.wrappedDek, 'base64')),
    dekDecipher.final(),
  ]);

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', dek, Buffer.from(envelope.nonce, 'base64'));
    decipher.setAAD(Buffer.from(expectedAad, 'utf8'));
    decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
      decipher.final(),
    ]);
    return plain.toString('utf8');
  } finally {
    dek.fill(0);
  }
}

/**
 * Re-wraps a field's DEK under a new master key without altering the underlying data ciphertext.
 */
export function rotateFieldEnvelope(
  envelope: EncryptedEnvelope,
  binding: { table: string; rowId: string; column: string },
  newKeyId: string
): EncryptedEnvelope {
  initDefaultKeyRing();
  const oldKek = KEY_RING.get(envelope.keyId);
  const newKek = KEY_RING.get(newKeyId);
  if (!oldKek || !newKek) throw new Error('Key unavailable for rotation.');

  const expectedAad = buildAad(binding.table, binding.rowId, binding.column);
  if (envelope.aad !== expectedAad) {
    throw new Error('Encrypted field binding mismatch.');
  }

  const dekDecipher = crypto.createDecipheriv('aes-256-gcm', oldKek, Buffer.from(envelope.dekNonce, 'base64'));
  dekDecipher.setAAD(Buffer.from(`dek:${envelope.keyId}:${expectedAad}`, 'utf8'));
  dekDecipher.setAuthTag(Buffer.from(envelope.dekTag, 'base64'));
  const dek = Buffer.concat([
    dekDecipher.update(Buffer.from(envelope.wrappedDek, 'base64')),
    dekDecipher.final(),
  ]);

  try {
    const newDekNonce = crypto.randomBytes(12);
    const dekCipher = crypto.createCipheriv('aes-256-gcm', newKek, newDekNonce);
    dekCipher.setAAD(Buffer.from(`dek:${newKeyId}:${expectedAad}`, 'utf8'));
    const newWrappedDek = Buffer.concat([dekCipher.update(dek), dekCipher.final()]);
    const newDekTag = dekCipher.getAuthTag();
    return {
      ...envelope,
      keyId: newKeyId,
      wrappedDek: newWrappedDek.toString('base64'),
      dekNonce: newDekNonce.toString('base64'),
      dekTag: newDekTag.toString('base64'),
    };
  } finally {
    dek.fill(0);
  }
}

export function computeBlindIndex(value: string, scope: string): string {
  initDefaultKeyRing();
  const key = KEY_RING.get(activeKeyId)!;
  return crypto
    .createHmac('sha256', key)
    .update(`${scope}:${value.trim().toLowerCase()}`, 'utf8')
    .digest('hex');
}

export function computeSha256(input: string): string {
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

/**
 * Computes a deterministic SHA-256 Merkle root over ordered entry hashes.
 */
export function computeMerkleRoot(hashes: string[]): string {
  if (hashes.length === 0) return computeSha256('EMPTY_MERKLE_TREE');
  let level = hashes.map((h) => h.toLowerCase());
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(computeSha256(`${left}|${right}`));
    }
    level = next;
  }
  return level[0];
}
