import { describe, it, expect } from 'vitest';
import { encryptRecord, decryptRecord, encryptApiKey, decryptApiKey, getVaultKey } from '../vault.js';

describe('vault', () => {
  it('getVaultKey returns a 32-byte buffer', () => {
    const key = getVaultKey();
    expect(Buffer.isBuffer(key)).toBe(true);
    expect(key.length).toBe(32);
  });

  it('encrypt/decrypt roundtrip preserves plaintext', () => {
    const plaintext = 'This is a secret log entry with sensitive data!';
    const { ciphertext, nonce } = encryptRecord(plaintext);
    const decrypted = decryptRecord(ciphertext, nonce);
    expect(decrypted).toBe(plaintext);
  });

  it('encrypt/decrypt works with large text', () => {
    const plaintext = 'A'.repeat(100000);
    const { ciphertext, nonce } = encryptRecord(plaintext);
    const decrypted = decryptRecord(ciphertext, nonce);
    expect(decrypted).toBe(plaintext);
  });

  it('encrypt/decrypt works with unicode text', () => {
    const plaintext = 'Error in module ñoño: 日本語テスト 🚀';
    const { ciphertext, nonce } = encryptRecord(plaintext);
    const decrypted = decryptRecord(ciphertext, nonce);
    expect(decrypted).toBe(plaintext);
  });

  it('produces different ciphertexts for same input (random nonce)', () => {
    const plaintext = 'Same input text';
    const result1 = encryptRecord(plaintext);
    const result2 = encryptRecord(plaintext);
    expect(result1.ciphertext.equals(result2.ciphertext)).toBe(false);
    expect(result1.nonce.equals(result2.nonce)).toBe(false);
  });

  it('rejects tampered ciphertext', () => {
    const { ciphertext, nonce } = encryptRecord('secret data');
    // Tamper with the ciphertext
    const tampered = Buffer.from(ciphertext);
    tampered[0] ^= 0xff;
    expect(() => decryptRecord(tampered, nonce)).toThrow();
  });

  it('rejects wrong nonce', () => {
    const { ciphertext } = encryptRecord('secret data');
    const wrongNonce = Buffer.alloc(12, 0);
    expect(() => decryptRecord(ciphertext, wrongNonce)).toThrow();
  });

  // API key encryption
  it('encryptApiKey/decryptApiKey roundtrip', () => {
    const key = 'gsk_abc123def456ghi789';
    const encrypted = encryptApiKey(key);
    expect(encrypted).not.toBe(key);
    expect(encrypted.split(':')).toHaveLength(3);
    const decrypted = decryptApiKey(encrypted);
    expect(decrypted).toBe(key);
  });

  it('decryptApiKey returns plain text for legacy keys', () => {
    const legacyKey = 'plain-text-key-no-colons';
    expect(decryptApiKey(legacyKey)).toBe(legacyKey);
  });
});
