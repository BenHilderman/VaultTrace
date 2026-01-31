// VaultTrace — Issue Grouping Engine
// Parses stack traces in JS/Python/Java, computes a structural signature for cross-case grouping.

import crypto from 'crypto';

// ==================== STACK TRACE PARSERS ====================

const JS_FRAME = /at\s+(?:(?<fn>[^\s(]+)\s+)?\(?(?<file>[^:)]+):(?<line>\d+):(?<col>\d+)\)?/;
const PYTHON_FRAME = /File\s+"(?<file>[^"]+)",\s+line\s+(?<line>\d+),\s+in\s+(?<fn>\S+)/;
const JAVA_FRAME = /at\s+(?<fn>[a-zA-Z0-9_.$]+)\((?<file>[^:)]+):(?<line>\d+)\)/;
const SWIFT_FRAME = /^\d+\s+\S+\s+0x[0-9a-fA-F]+\s+(?<fn>[^\s+]+)\s*\+\s*(?<offset>\d+)/;
const GDB_FRAME = /^#\d+\s+(?:0x[0-9a-fA-F]+\s+in\s+)?(?<fn>[^\s(]+)\s*\(.*?\)\s+at\s+(?<file>[^:]+):(?<line>\d+)/;

/**
 * extractLanguage(text)
 * Heuristic detection of language from log/stack trace content.
 */
export function extractLanguage(text) {
  if (!text || typeof text !== 'string') return 'unknown';

  // Check for language-specific patterns
  if (/Traceback \(most recent call last\)/i.test(text) ||
      /File ".*\.py"/i.test(text) ||
      /\.py", line \d+/i.test(text)) {
    return 'python';
  }

  if (/at\s+[a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)/m.test(text) ||
      /java\.[a-z]+\./i.test(text) ||
      /javax?\./i.test(text) ||
      /\.java:\d+/i.test(text)) {
    return 'java';
  }

  if (/at\s+\S+\s+\(.*\.(?:js|ts|mjs|cjs):\d+:\d+\)/m.test(text) ||
      /at\s+\S+\s+\((?:node:)?internal\//m.test(text) ||
      /\.(?:js|ts|mjs|cjs):\d+:\d+/m.test(text) ||
      /node_modules\//i.test(text)) {
    return 'javascript';
  }

  if (/goroutine\s+\d+/i.test(text) || /\.go:\d+/i.test(text)) return 'go';
  if (/\.rb:\d+:in/i.test(text)) return 'ruby';
  if (/\.rs:\d+:\d+/i.test(text) || /panicked at/i.test(text)) return 'rust';

  // Swift/iOS crash reports
  if (/\d+\s+\S+\s+0x[0-9a-fA-F]+\s+\S+\s*\+\s*\d+/m.test(text) ||
      /\.swift:\d+/i.test(text) ||
      /Thread \d+ Crashed/i.test(text)) {
    return 'swift';
  }

  // C/C++ (GDB backtrace)
  if (/^#\d+\s+0x[0-9a-fA-F]+\s+in\s+/m.test(text) ||
      /\.(?:c|cpp|cc|cxx|h|hpp):\d+/i.test(text) ||
      /Segmentation fault/i.test(text) ||
      /SIGSEGV|SIGABRT|SIGBUS/i.test(text)) {
    return 'cpp';
  }

  // Docker/container logs
  if (/container_name.*\|/m.test(text) ||
      /docker-compose|docker compose/i.test(text) ||
      /\b(?:Exited|Restarting)\s+\(\d+\)/i.test(text)) {
    return 'docker';
  }

  // CI/GitHub Actions
  if (/##\[error\]/m.test(text) ||
      /Run\s+step\s+failed/i.test(text) ||
      /\bGitHub Actions\b/i.test(text) ||
      /\bCI\b.*\bfailed\b/i.test(text)) {
    return 'ci';
  }

  // HTTP errors
  if (/HTTP\/[\d.]+\s+[45]\d\d/m.test(text)) return 'http';

  return 'unknown';
}

/**
 * extractErrorType(text)
 * Extracts the error type/name from the first error-like line.
 */
export function extractErrorType(text) {
  if (!text || typeof text !== 'string') return 'UnknownError';

  const lines = text.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();

    // Java fully-qualified: java.lang.NullPointerException: message -> NullPointerException
    const javaFQ = trimmed.match(/(?:^|\s)(?:[a-z][a-zA-Z0-9_]*\.)+([A-Z][a-zA-Z0-9_]*(?:Error|Exception|Fault|Failure))\b/);
    if (javaFQ) return javaFQ[1];

    // JS/generic: SomeError: message or SomeException: message
    const typedError = trimmed.match(/(?:^|\s)([A-Z][a-zA-Z0-9_]*(?:Error|Exception|Fault|Failure))\b/);
    if (typedError) return typedError[1];

    // Python: ModuleName.ErrorClass: message (at end of traceback)
    const pythonError = trimmed.match(/^([a-zA-Z0-9_.]+(?:Error|Exception|Warning))\s*:/);
    if (pythonError) {
      const full = pythonError[1];
      const lastDot = full.lastIndexOf('.');
      return lastDot >= 0 ? full.substring(lastDot + 1) : full;
    }

    // Generic: ERROR keyword followed by a class name
    const genericError = trimmed.match(/\bERROR\b.*?([A-Z][a-zA-Z0-9_$.]*(?:Error|Exception))/);
    if (genericError) return genericError[1];

    // FATAL/PANIC/OOM
    if (/\bFATAL\b/i.test(trimmed)) return 'FatalError';
    if (/\bPANIC\b/i.test(trimmed)) return 'PanicError';
    if (/\bOOM(?:Killed)?\b/i.test(trimmed)) return 'OutOfMemoryError';
  }

  return 'UnknownError';
}

/**
 * parseStackTrace(text, language?)
 * Extracts structured frames from a stack trace.
 * Returns array of { fn, file, line }
 */
export function parseStackTrace(text, language) {
  if (!text || typeof text !== 'string') return [];

  const lang = language || extractLanguage(text);
  const lines = text.split('\n');
  const frames = [];

  for (const line of lines) {
    const trimmed = line.trim();
    let match;

    if (lang === 'javascript' || lang === 'unknown') {
      match = JS_FRAME.exec(trimmed);
      if (match) {
        frames.push({
          fn: match.groups.fn || '<anonymous>',
          file: match.groups.file,
          line: parseInt(match.groups.line, 10),
        });
        continue;
      }
    }

    if (lang === 'python' || lang === 'unknown') {
      match = PYTHON_FRAME.exec(trimmed);
      if (match) {
        frames.push({
          fn: match.groups.fn,
          file: match.groups.file,
          line: parseInt(match.groups.line, 10),
        });
        continue;
      }
    }

    if (lang === 'java' || lang === 'unknown') {
      match = JAVA_FRAME.exec(trimmed);
      if (match) {
        frames.push({
          fn: match.groups.fn,
          file: match.groups.file,
          line: parseInt(match.groups.line, 10),
        });
        continue;
      }
    }

    if (lang === 'swift' || lang === 'unknown') {
      match = SWIFT_FRAME.exec(trimmed);
      if (match) {
        frames.push({
          fn: match.groups.fn,
          file: 'unknown',
          line: parseInt(match.groups.offset, 10),
        });
        continue;
      }
    }

    if (lang === 'cpp' || lang === 'unknown') {
      match = GDB_FRAME.exec(trimmed);
      if (match) {
        frames.push({
          fn: match.groups.fn,
          file: match.groups.file,
          line: parseInt(match.groups.line, 10),
        });
        continue;
      }
    }
  }

  return frames;
}

/**
 * normalizeFrame(frame)
 * Strips line numbers and absolute paths, keeps fn + base filename.
 */
function normalizeFrame(frame) {
  // Extract base filename (strip directories)
  const basefile = frame.file
    ? frame.file.replace(/^.*[/\\]/, '').replace(/:\d+$/, '')
    : 'unknown';

  // For Java, simplify the fully-qualified name to Class.method
  let fn = frame.fn || '<anonymous>';
  const javaParts = fn.split('.');
  if (javaParts.length > 2) {
    fn = javaParts.slice(-2).join('.');
  }

  return `${fn}@${basefile}`;
}

/**
 * computeSignature(text)
 * Computes a 16-char hex signature for cross-case issue grouping.
 * Algorithm:
 *   1. Extract error type
 *   2. Extract top 3 frames, normalize
 *   3. SHA-256 hash of errorType + ":" + normalizedFrames.join("|")
 *   4. Take first 16 hex chars
 */
export function computeSignature(text) {
  if (!text || typeof text !== 'string') return null;

  const errorType = extractErrorType(text);
  const frames = parseStackTrace(text);
  const topFrames = frames.slice(0, 3).map(normalizeFrame);

  // If no frames found, hash the error type + first error line
  const signatureInput = topFrames.length > 0
    ? `${errorType}:${topFrames.join('|')}`
    : `${errorType}:${extractFirstErrorLine(text)}`;

  return crypto
    .createHash('sha256')
    .update(signatureInput)
    .digest('hex')
    .substring(0, 16);
}

/**
 * extractFirstErrorLine(text)
 * Fallback: extracts the first line containing an error keyword, normalized.
 */
function extractFirstErrorLine(text) {
  const lines = text.split('\n');
  for (const line of lines) {
    const trimmed = line.trim();
    if (/\b(?:ERROR|Exception|Traceback|FATAL|PANIC|OOM)\b/i.test(trimmed)) {
      // Normalize: strip timestamps, line numbers, addresses
      return trimmed
        .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*/g, '')
        .replace(/0x[0-9a-fA-F]+/g, '')
        .replace(/:\d+/g, '')
        .replace(/\s+/g, ' ')
        .trim()
        .substring(0, 200);
    }
  }
  return 'no-error-line';
}
