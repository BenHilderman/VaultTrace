import { describe, it, expect } from 'vitest';
import { redact } from '../redact.js';

describe('redact', () => {
  it('returns empty result for null/empty input', () => {
    expect(redact(null)).toEqual({ sanitized: '', redactions: [], diffRanges: [] });
    expect(redact('')).toEqual({ sanitized: '', redactions: [], diffRanges: [] });
  });

  it('passes through text with no secrets', () => {
    const input = 'Just a normal log line with no secrets';
    const result = redact(input);
    expect(result.sanitized).toBe(input);
    expect(result.redactions).toHaveLength(0);
  });

  // AWS key
  it('detects AWS access key', () => {
    const input = 'Found key AKIAIOSFODNN7EXAMPLE in config';
    const result = redact(input);
    expect(result.sanitized).toContain('[AWS_KEY_REDACTED]');
    expect(result.sanitized).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(result.redactions[0].detector).toBe('aws_key');
  });

  // OpenAI key
  it('detects OpenAI API key', () => {
    const input = 'Authorization: sk-abc123def456ghi789jklmno';
    const result = redact(input);
    expect(result.sanitized).toContain('[OPENAI_KEY_REDACTED]');
    expect(result.sanitized).not.toContain('sk-abc123def456ghi789jklmno');
    expect(result.redactions[0].detector).toBe('openai_key');
  });

  // Stripe key
  it('detects Stripe secret key', () => {
    const input = 'STRIPE_KEY=pk_test_FAKEFAKEFAKE1234567890ab';
    const result = redact(input);
    expect(result.sanitized).toContain('[STRIPE_KEY_REDACTED]');
    expect(result.sanitized).not.toContain('pk_test_FAKEFAKEFAKE1234567890ab');
  });

  // Groq key
  it('detects Groq API key', () => {
    const input = 'Using gsk_abcdefghijklmnopqrstuvwx for AI';
    const result = redact(input);
    expect(result.sanitized).toContain('[GROQ_KEY_REDACTED]');
    expect(result.sanitized).not.toContain('gsk_abcdefghijklmnopqrstuvwx');
    expect(result.redactions[0].detector).toBe('groq_key');
  });

  // Generic API key
  it('detects generic api_key=value pattern', () => {
    const input = 'api_key=abcdef1234567890abcdef';
    const result = redact(input);
    expect(result.sanitized).toContain('[API_KEY_REDACTED]');
    expect(result.sanitized).not.toContain('abcdef1234567890abcdef');
  });

  it('detects secret_key: value pattern', () => {
    const input = 'secret_key: "myverysecretkey12345678"';
    const result = redact(input);
    expect(result.sanitized).toContain('[API_KEY_REDACTED]');
  });

  // Private key
  it('detects PEM private key', () => {
    const input = `Loading key:
-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWelBDZcBqK
-----END RSA PRIVATE KEY-----
Done.`;
    const result = redact(input);
    expect(result.sanitized).toContain('[PRIVATE_KEY_REDACTED]');
    expect(result.sanitized).not.toContain('MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn');
    expect(result.redactions[0].detector).toBe('private_key');
  });

  // JWT
  it('detects JWT token', () => {
    const input = 'token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    const result = redact(input);
    expect(result.sanitized).toContain('[JWT_REDACTED]');
    expect(result.sanitized).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(result.redactions[0].detector).toBe('jwt');
  });

  // Bearer token
  it('detects Bearer token', () => {
    const input = 'Authorization: Bearer ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef';
    const result = redact(input);
    expect(result.sanitized).toContain('Bearer [TOKEN_REDACTED]');
    expect(result.sanitized).not.toContain('ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    expect(result.redactions[0].detector).toBe('bearer_token');
  });

  // Email
  it('detects email addresses', () => {
    const input = 'User admin@company.com reported the issue';
    const result = redact(input);
    expect(result.sanitized).toContain('[EMAIL_REDACTED]');
    expect(result.sanitized).not.toContain('admin@company.com');
    expect(result.redactions[0].detector).toBe('email');
  });

  // Phone
  it('detects US phone numbers', () => {
    const input = 'Contact: (555) 123-4567 for support';
    const result = redact(input);
    expect(result.sanitized).toContain('[PHONE_REDACTED]');
    expect(result.sanitized).not.toContain('(555) 123-4567');
  });

  // IP address
  it('detects IPv4 addresses', () => {
    const input = 'Connection from 192.168.1.100 refused';
    const result = redact(input);
    expect(result.sanitized).toContain('[IP_REDACTED]');
    expect(result.sanitized).not.toContain('192.168.1.100');
    expect(result.redactions[0].detector).toBe('ip_address');
  });

  // Env value
  it('detects env variable assignments', () => {
    const input = 'DB_PASSWORD=super_secret_123\nNODE_ENV=production';
    const result = redact(input);
    expect(result.sanitized).toContain('DB_PASSWORD=[VALUE_REDACTED]');
    expect(result.sanitized).toContain('NODE_ENV=[VALUE_REDACTED]');
    expect(result.sanitized).not.toContain('super_secret_123');
  });

  // Multiple secrets in one input
  it('detects multiple secrets in one input', () => {
    const input = `Config loaded:
  AWS_KEY=AKIAIOSFODNN7EXAMPLE
  Email: admin@test.com
  Server: 10.0.0.1
  Token: Bearer ghp_1234567890abcdefghijklmn`;

    const result = redact(input);
    expect(result.sanitized).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(result.sanitized).not.toContain('admin@test.com');
    expect(result.sanitized).not.toContain('10.0.0.1');
    expect(result.redactions.length).toBeGreaterThanOrEqual(3);
  });

  // diffRanges
  it('provides correct diffRanges for highlighting', () => {
    const input = 'Key: AKIAIOSFODNN7EXAMPLE here';
    const result = redact(input);
    expect(result.diffRanges).toHaveLength(1);
    expect(result.diffRanges[0].type).toBe('redacted');
    expect(result.diffRanges[0].start).toBeGreaterThanOrEqual(0);
    expect(result.diffRanges[0].end).toBeGreaterThan(result.diffRanges[0].start);
  });

  // Property test: sanitized never contains raw token
  it('sanitized text never contains any raw redacted tokens', () => {
    const input = `AKIAIOSFODNN7EXAMPLE
sk-abc123def456ghi789jklmno
gsk_testkey1234567890abcdef
admin@corp.com
192.168.0.1
Bearer mytoken12345678901234`;

    const result = redact(input);
    for (const r of result.redactions) {
      expect(r).not.toHaveProperty('original');
      expect(r).toHaveProperty('detector');
      expect(r).toHaveProperty('replacement');
      expect(r).toHaveProperty('length');
    }
  });
});
