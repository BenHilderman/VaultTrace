import { describe, it, expect } from 'vitest';
import { parseStackTrace, computeSignature, extractLanguage, extractErrorType } from '../signature.js';

describe('extractLanguage', () => {
  it('detects JavaScript', () => {
    const text = `TypeError: Cannot read property 'foo' of undefined
    at Object.process (/app/server.js:42:15)
    at Router.handle (/app/node_modules/express/lib/router/index.js:174:12)`;
    expect(extractLanguage(text)).toBe('javascript');
  });

  it('detects Python', () => {
    const text = `Traceback (most recent call last):
  File "/app/main.py", line 42, in process
    result = db.query(sql)
  File "/app/db.py", line 15, in query
    raise ConnectionError("timeout")
ConnectionError: timeout`;
    expect(extractLanguage(text)).toBe('python');
  });

  it('detects Java', () => {
    const text = `java.lang.NullPointerException: null
    at com.app.Service.process(Service.java:42)
    at com.app.Handler.handle(Handler.java:88)`;
    expect(extractLanguage(text)).toBe('java');
  });

  it('returns unknown for plain text', () => {
    expect(extractLanguage('just some random log output')).toBe('unknown');
  });

  it('returns unknown for null', () => {
    expect(extractLanguage(null)).toBe('unknown');
  });
});

describe('extractErrorType', () => {
  it('extracts Java exceptions', () => {
    expect(extractErrorType('java.lang.NullPointerException: null')).toBe('NullPointerException');
  });

  it('extracts JavaScript errors', () => {
    expect(extractErrorType('TypeError: Cannot read property of undefined')).toBe('TypeError');
  });

  it('extracts Python errors', () => {
    expect(extractErrorType('ConnectionError: timeout after 30s')).toBe('ConnectionError');
  });

  it('detects OOM', () => {
    expect(extractErrorType('OOMKilled by kernel')).toBe('OutOfMemoryError');
  });

  it('detects FATAL', () => {
    expect(extractErrorType('FATAL: database connection failed')).toBe('FatalError');
  });

  it('returns UnknownError for no match', () => {
    expect(extractErrorType('just info logs')).toBe('UnknownError');
  });
});

describe('parseStackTrace', () => {
  it('parses JavaScript stack frames', () => {
    const text = `Error: connection timeout
    at Database.query (/app/db.js:42:15)
    at UserService.findById (/app/services/user.js:18:22)
    at Router.handle (/app/routes/api.js:55:10)`;

    const frames = parseStackTrace(text, 'javascript');
    expect(frames).toHaveLength(3);
    expect(frames[0].fn).toBe('Database.query');
    expect(frames[0].file).toBe('/app/db.js');
    expect(frames[0].line).toBe(42);
  });

  it('parses Python stack frames', () => {
    const text = `Traceback (most recent call last):
  File "/app/main.py", line 42, in process
    result = db.query(sql)
  File "/app/db.py", line 15, in query
    raise ConnectionError("timeout")`;

    const frames = parseStackTrace(text, 'python');
    expect(frames).toHaveLength(2);
    expect(frames[0].fn).toBe('process');
    expect(frames[0].file).toBe('/app/main.py');
    expect(frames[0].line).toBe(42);
  });

  it('parses Java stack frames', () => {
    const text = `java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)
  at com.payment.api.Router.handle(Router.java:234)`;

    const frames = parseStackTrace(text, 'java');
    expect(frames).toHaveLength(3);
    expect(frames[0].fn).toBe('com.payment.checkout.CartSerializer.serialize');
    expect(frames[0].file).toBe('CartSerializer.java');
    expect(frames[0].line).toBe(142);
  });

  it('returns empty for non-stack text', () => {
    expect(parseStackTrace('just info logs')).toEqual([]);
  });

  it('returns empty for null', () => {
    expect(parseStackTrace(null)).toEqual([]);
  });
});

describe('computeSignature', () => {
  it('returns 16-char hex string', () => {
    const text = `java.lang.NullPointerException
  at com.app.Service.process(Service.java:42)
  at com.app.Handler.handle(Handler.java:88)`;

    const sig = computeSignature(text);
    expect(sig).toMatch(/^[0-9a-f]{16}$/);
  });

  it('same stack (different line numbers) -> same signature', () => {
    const text1 = `java.lang.NullPointerException
  at com.app.Service.process(Service.java:42)
  at com.app.Handler.handle(Handler.java:88)`;

    const text2 = `java.lang.NullPointerException
  at com.app.Service.process(Service.java:99)
  at com.app.Handler.handle(Handler.java:200)`;

    expect(computeSignature(text1)).toBe(computeSignature(text2));
  });

  it('different error types -> different signatures', () => {
    const text1 = `java.lang.NullPointerException
  at com.app.Service.process(Service.java:42)`;

    const text2 = `java.lang.OutOfMemoryError
  at com.app.Service.process(Service.java:42)`;

    expect(computeSignature(text1)).not.toBe(computeSignature(text2));
  });

  it('different call stacks -> different signatures', () => {
    const text1 = `TypeError: undefined
  at Database.query (/app/db.js:42:15)
  at UserService.find (/app/user.js:10:5)`;

    const text2 = `TypeError: undefined
  at Cache.get (/app/cache.js:20:10)
  at ProductService.list (/app/product.js:30:5)`;

    expect(computeSignature(text1)).not.toBe(computeSignature(text2));
  });

  it('returns null for empty input', () => {
    expect(computeSignature(null)).toBeNull();
    expect(computeSignature('')).toBeNull();
  });

  it('produces a signature even without stack frames', () => {
    const text = 'ERROR OOMKilled by kernel';
    const sig = computeSignature(text);
    expect(sig).toMatch(/^[0-9a-f]{16}$/);
  });

  it('JS stack with different line numbers -> same signature', () => {
    const text1 = `Error: connection refused
    at Database.connect (/app/db.js:10:5)
    at App.start (/app/index.js:20:10)`;

    const text2 = `Error: connection refused
    at Database.connect (/app/db.js:50:5)
    at App.start (/app/index.js:80:10)`;

    expect(computeSignature(text1)).toBe(computeSignature(text2));
  });

  it('Python stack with different line numbers -> same signature', () => {
    const text1 = `Traceback (most recent call last):
  File "/app/main.py", line 10, in process
  File "/app/db.py", line 20, in query
ConnectionError: timeout`;

    const text2 = `Traceback (most recent call last):
  File "/app/main.py", line 99, in process
  File "/app/db.py", line 50, in query
ConnectionError: timeout`;

    expect(computeSignature(text1)).toBe(computeSignature(text2));
  });
});
