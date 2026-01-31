// VaultTrace — Secret/PII Redaction Engine
// Pure function, no dependencies. Detects and redacts secrets/PII from raw text.

const DETECTORS = [
  {
    name: 'aws_key',
    pattern: /AKIA[0-9A-Z]{16}/g,
    replacement: '[AWS_KEY_REDACTED]',
  },
  {
    name: 'openai_key',
    pattern: /sk-[a-zA-Z0-9]{20,}/g,
    replacement: '[OPENAI_KEY_REDACTED]',
  },
  {
    name: 'stripe_key',
    pattern: /(?:sk|pk)_(?:test|live)_[a-zA-Z0-9]{24,}/g,
    replacement: '[STRIPE_KEY_REDACTED]',
  },
  {
    name: 'groq_key',
    pattern: /gsk_[a-zA-Z0-9]{20,}/g,
    replacement: '[GROQ_KEY_REDACTED]',
  },
  {
    name: 'github_token',
    pattern: /(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,}/g,
    replacement: '[GITHUB_TOKEN_REDACTED]',
  },
  {
    name: 'slack_token',
    pattern: /xox[bpsoar]-[a-zA-Z0-9\-]{10,}/g,
    replacement: '[SLACK_TOKEN_REDACTED]',
  },
  {
    name: 'google_api_key',
    pattern: /AIza[0-9A-Za-z\-_]{35}/g,
    replacement: '[GOOGLE_KEY_REDACTED]',
  },
  {
    name: 'db_connection_string',
    pattern: /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s'"]+/gi,
    replacement: '[DB_URL_REDACTED]',
  },
  {
    name: 'password_assignment',
    pattern: /(password|passwd|pwd|pass)\s*[:=]\s*['"]?([^\s'"]{4,})['"]?/gi,
    replacement: '$1=[PASSWORD_REDACTED]',
  },
  {
    name: 'generic_api_key',
    pattern: /(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*['"]?([a-zA-Z0-9_\-]{20,})['"]?/gi,
    replacement: '$1=[API_KEY_REDACTED]',
  },
  {
    name: 'private_key',
    pattern: /-----BEGIN[A-Z ]*PRIVATE KEY-----[\s\S]*?-----END[A-Z ]*PRIVATE KEY-----/g,
    replacement: '[PRIVATE_KEY_REDACTED]',
  },
  {
    name: 'jwt',
    pattern: /eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g,
    replacement: '[JWT_REDACTED]',
  },
  {
    name: 'bearer_token',
    pattern: /Bearer\s+[a-zA-Z0-9_\-.]{20,}/g,
    replacement: 'Bearer [TOKEN_REDACTED]',
  },
  {
    name: 'email',
    pattern: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g,
    replacement: '[EMAIL_REDACTED]',
  },
  {
    name: 'phone',
    pattern: /(?:\+1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b/g,
    replacement: '[PHONE_REDACTED]',
  },
  {
    name: 'ip_address',
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g,
    replacement: '[IP_REDACTED]',
  },
];

// env_value is special — line-by-line pattern
const ENV_VALUE_PATTERN = /^([A-Z_]{2,})=(.+)$/;

/**
 * redact(rawText)
 * Returns { sanitized, redactions, diffRanges }
 * - sanitized: text with secrets/PII replaced
 * - redactions: array of { detector, replacement, length } (never stores originals)
 * - diffRanges: array of { start, end, type } for frontend diff highlighting
 */
export function redact(rawText) {
  if (!rawText || typeof rawText !== 'string') {
    return { sanitized: rawText || '', redactions: [], diffRanges: [] };
  }

  const redactions = [];

  // Phase 1: collect all regex-based matches with positions
  // Work on a copy to track offset shifts
  let working = rawText;

  // First pass: find all matches and their positions in the ORIGINAL text
  const allMatches = [];

  for (const detector of DETECTORS) {
    const regex = new RegExp(detector.pattern.source, detector.pattern.flags);
    let match;
    while ((match = regex.exec(rawText)) !== null) {
      let replacement = detector.replacement;
      if (match[1] && replacement.includes('$1')) {
        replacement = replacement.replace('$1', match[1]);
      }
      allMatches.push({
        detector: detector.name,
        original: match[0],
        replacement,
        start: match.index,
        end: match.index + match[0].length,
      });
    }
  }

  // Phase 2: env_value detection (line-by-line)
  const lines = rawText.split('\n');
  let lineOffset = 0;
  for (const line of lines) {
    const envMatch = ENV_VALUE_PATTERN.exec(line);
    if (envMatch) {
      const key = envMatch[1];
      const valueStart = lineOffset + key.length + 1; // after KEY=
      const valueEnd = lineOffset + line.length;
      // Only add if not already covered by another detector
      const alreadyCovered = allMatches.some(m =>
        m.start <= valueStart && m.end >= valueEnd
      );
      if (!alreadyCovered) {
        allMatches.push({
          detector: 'env_value',
          original: envMatch[2],
          replacement: '[VALUE_REDACTED]',
          start: valueStart,
          end: valueEnd,
        });
      }
    }
    lineOffset += line.length + 1; // +1 for \n
  }

  // Sort by start position (earliest first), then by length (longest first for overlaps)
  allMatches.sort((a, b) => a.start - b.start || (b.end - b.start) - (a.end - a.start));

  // Deduplicate overlapping matches — keep the first (earliest/longest)
  const deduped = [];
  let lastEnd = -1;
  for (const match of allMatches) {
    if (match.start >= lastEnd) {
      deduped.push(match);
      lastEnd = match.end;
    }
  }

  // Phase 3: build sanitized text and diffRanges
  const parts = [];
  const diffRanges = [];
  let cursor = 0;
  let offsetShift = 0;

  for (const match of deduped) {
    // Add text before the match
    if (match.start > cursor) {
      parts.push(rawText.substring(cursor, match.start));
    }

    const sanitizedStart = match.start + offsetShift;

    // For env_value, format as KEY=[VALUE_REDACTED]
    let replacementText;
    if (match.detector === 'env_value') {
      replacementText = match.replacement;
    } else {
      replacementText = match.replacement;
    }

    parts.push(replacementText);

    const sanitizedEnd = sanitizedStart + replacementText.length;
    offsetShift += replacementText.length - (match.end - match.start);

    redactions.push({
      detector: match.detector,
      replacement: replacementText,
      length: match.original.length,
    });

    diffRanges.push({
      start: sanitizedStart,
      end: sanitizedEnd,
      type: 'redacted',
    });

    cursor = match.end;
  }

  // Add remaining text
  if (cursor < rawText.length) {
    parts.push(rawText.substring(cursor));
  }

  const sanitized = parts.join('');

  return { sanitized, redactions, diffRanges };
}
