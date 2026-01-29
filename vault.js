// VaultTrace — Per-Record Encryption Module
// AES-256-GCM encryption for raw logs at rest and API key storage.

import crypto from 'crypto';

/**
 * getVaultKey()
 * Returns a 32-byte key for AES-256-GCM.
 * Prefers VAULT_MASTER_KEY (64-char hex), falls back to SESSION_SECRET + scryptSync.
 */
export function getVaultKey() {
  const masterKey = process.env.VAULT_MASTER_KEY;
  if (masterKey && /^[0-9a-fA-F]{64}$/.test(masterKey)) {
    return Buffer.from(masterKey, 'hex');
  }
  const secret = process.env.SESSION_SECRET || 'vaulttrace-dev-secret-change-in-prod';
  return crypto.scryptSync(secret, 'vaulttrace-key-salt', 32);
}

/**
 * encryptRecord(plaintext)
 * Encrypts raw text using AES-256-GCM with random 12-byte nonce.
 * Returns { ciphertext: Buffer, nonce: Buffer }
 * The ciphertext includes the 16-byte auth tag appended at the end.
 */
export function encryptRecord(plaintext) {
  const key = getVaultKey();
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const encrypted = Buffer.concat([
    cipher.update(plaintext, 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag(); // 16 bytes
  // Append auth tag to ciphertext for storage
  const ciphertext = Buffer.concat([encrypted, tag]);
  return { ciphertext, nonce };
}

/**
 * decryptRecord(ciphertext, nonce)
 * Decrypts a record encrypted by encryptRecord.
 * Extracts the 16-byte auth tag from the end of ciphertext.
 */
export function decryptRecord(ciphertext, nonce) {
  const key = getVaultKey();
  const ciphertextBuf = Buffer.isBuffer(ciphertext) ? ciphertext : Buffer.from(ciphertext);
  const nonceBuf = Buffer.isBuffer(nonce) ? nonce : Buffer.from(nonce);

  // Last 16 bytes are the auth tag
  const tag = ciphertextBuf.subarray(ciphertextBuf.length - 16);
  const encrypted = ciphertextBuf.subarray(0, ciphertextBuf.length - 16);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonceBuf);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final(),
  ]);
  return decrypted.toString('utf8');
}

/**
 * encryptApiKey(plaintext)
 * Encrypts an API key for storage. Returns hex string: iv:tag:ciphertext
 */
export function encryptApiKey(plaintext) {
  const key = getVaultKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const tag = cipher.getAuthTag().toString('hex');
  return iv.toString('hex') + ':' + tag + ':' + encrypted;
}

/**
 * decryptApiKey(stored)
 * Decrypts a stored API key. Falls back to returning raw string for legacy plain text keys.
 */
export function decryptApiKey(stored) {
  try {
    const parts = stored.split(':');
    if (parts.length !== 3) return stored; // legacy plain text key
    const [ivHex, tagHex, ciphertext] = parts;
    const key = getVaultKey();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivHex, 'hex'));
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    let decrypted = decipher.update(ciphertext, 'hex', 'utf8');
    decrypted += decipher.final('utf8');
    return decrypted;
  } catch {
    return stored;
  }
}
