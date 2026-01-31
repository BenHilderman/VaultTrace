// deterministic log parsing engine — pure functions, zero dependencies

import crypto from 'crypto';

// timestamp patterns
const TIMESTAMP_PATTERNS = [
  // ISO 8601: 2024-01-15T14:30:00.000Z or 2024-01-15T14:30:00+00:00
  { regex: /(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/g, parse: (m) => new Date(m) },
  // syslog-style: Jan 15 14:30:00 or Jan  5 14:30:00
  { regex: /((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/g, parse: (m) => {
    const now = new Date();
    const d = new Date(`${m} ${now.getFullYear()}`);
    return isNaN(d.getTime()) ? null : d;
  }},
  // YYYY-MM-DD HH:MM:SS
  { regex: /(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)/g, parse: (m) => new Date(m.replace(' ', 'T')) },
  // epoch seconds (10 digits) or millis (13 digits)
  { regex: /\b(1\d{9}(?:\d{3})?)\b/g, parse: (m) => {
    const n = parseInt(m, 10);
    return new Date(m.length === 13 ? n : n * 1000);
  }},
];

// severity classification by keyword
const SEVERITY_KEYWORDS = {
  critical: [/\bFATAL\b/i, /\bOOM\b/i, /\bOOMKilled\b/i, /\bPANIC\b/i, /\bSEGFAULT\b/i, /\bkill -9\b/i, /\bcore dump\b/i],
  error:    [/\bERROR\b/i, /\bException\b/i, /\bfailed\b/i, /\bcrash(?:ed)?\b/i, /\bTraceback\b/i],
  warning:  [/\bWARN(?:ING)?\b/i, /\bdeprecated\b/i, /\bretry\b/i],
  deploy:   [/\bdeploy(?:ing|ed|ment)?\b/i, /\brestart(?:ing|ed)?\b/i, /\brollback\b/i, /\bscaling\b/i, /\brolling update\b/i],
  performance: [/\btimeout\b/i, /\blatency\b/i, /\bslow\b/i, /\bthrottle\b/i, /\bbackpressure\b/i, /\bcircuit.?breaker\b/i],
  info:     [/\bINFO\b/i, /\bDEBUG\b/i, /\bstarted\b/i, /\bready\b/i, /\blistening\b/i, /\bhealthy\b/i],
};

function classifyLine(line) {
  // explicit log levels take priority over content-based classification
  if (/\bFATAL\b/i.test(line) || /\bOOM\b/i.test(line) || /\bPANIC\b/i.test(line)) return 'critical';
  if (/\bERROR\b/i.test(line)) return 'error';
  if (/\bWARN(?:ING)?\b/i.test(line)) return 'warning';
  if (/\bINFO\b/i.test(line) || /\bDEBUG\b/i.test(line)) return 'info';

  // content-based classification for lines without explicit log levels
  for (const [severity, patterns] of Object.entries(SEVERITY_KEYWORDS)) {
    if (severity === 'critical' || severity === 'error' || severity === 'warning' || severity === 'info') continue;
    for (const pat of patterns) {
      if (pat.test(line)) return severity;
    }
  }
  return 'info';
}

/**
 * parseTimeline(logs)
 * Extract timestamped events from raw log text.
 * Returns sorted array of { timestamp, line, severity, raw }
 * Deduplicates events within 1-second windows.
 */
export function parseTimeline(logs) {
  if (!logs || typeof logs !== 'string') return [];

  const lines = logs.split('\n');
  const events = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;

    let timestamp = null;
    for (const { regex, parse } of TIMESTAMP_PATTERNS) {
      regex.lastIndex = 0;
      const match = regex.exec(trimmed);
      if (match) {
        const parsed = parse(match[1]);
        if (parsed && !isNaN(parsed.getTime())) {
          timestamp = parsed;
          break;
        }
      }
    }

    const severity = classifyLine(trimmed);

    // skip pure info lines without timestamps for timeline
    if (!timestamp && severity === 'info') continue;

    events.push({
      timestamp: timestamp ? timestamp.toISOString() : null,
      line: trimmed.substring(0, 200),
      severity,
      raw: trimmed,
    });
  }

  // sort by timestamp (nulls at end)
  events.sort((a, b) => {
    if (!a.timestamp && !b.timestamp) return 0;
    if (!a.timestamp) return 1;
    if (!b.timestamp) return -1;
    return new Date(a.timestamp) - new Date(b.timestamp);
  });

  // strip timestamp prefix from a line for comparison
  function stripTimestamp(line) {
    return line
      .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*/g, '')
      .replace(/(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/g, '')
      .replace(/\b1\d{9,12}\b/g, '')
      .trim();
  }

  // dedup within 1-second windows
  const deduped = [];
  for (const event of events) {
    if (deduped.length === 0) {
      deduped.push(event);
      continue;
    }
    const prev = deduped[deduped.length - 1];
    if (
      prev.timestamp && event.timestamp &&
      Math.abs(new Date(event.timestamp) - new Date(prev.timestamp)) < 1000 &&
      stripTimestamp(prev.line) === stripTimestamp(event.line)
    ) {
      continue; // skip duplicate within 1s window
    }
    deduped.push(event);
  }

  return deduped;
}

/**
 * clusterErrors(logs)
 * Find error blocks (ERROR/Exception/Traceback + next 10 lines),
 * normalize (strip addresses, line numbers, UUIDs, timestamps),
 * SHA-256 fingerprint, group by fingerprint, keep 3 raw samples per cluster.
 */
export function clusterErrors(logs) {
  if (!logs || typeof logs !== 'string') return [];

  const lines = logs.split('\n');
  const errorBlocks = [];
  const errorStartPattern = /\b(?:ERROR|Exception|Traceback|FATAL|PANIC|OOM)\b/i;

  // collect error start positions
  const errorStarts = [];
  for (let i = 0; i < lines.length; i++) {
    if (errorStartPattern.test(lines[i])) {
      errorStarts.push(i);
    }
  }

  // build error blocks, stopping at the next error start or 10 lines
  for (let idx = 0; idx < errorStarts.length; idx++) {
    const start = errorStarts[idx];
    const nextStart = idx + 1 < errorStarts.length ? errorStarts[idx + 1] : lines.length;
    const end = Math.min(start + 11, nextStart, lines.length);
    const block = lines.slice(start, end).join('\n');
    errorBlocks.push({ raw: block, startLine: start });
  }

  // normalize for fingerprinting
  function normalize(text) {
    return text
      .replace(/0x[0-9a-fA-F]+/g, '<ADDR>')          // hex addresses
      .replace(/\b\d{1,5}(?=\s*[,)}\]])/g, '<NUM>')   // line numbers
      .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '<UUID>') // UUIDs
      .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s]*/g, '<TS>') // timestamps
      .replace(/\b1\d{9,12}\b/g, '<EPOCH>')            // epoch timestamps
      .replace(/:\d+/g, ':<LINE>')                      // file:line patterns
      .replace(/\s+/g, ' ')
      .trim();
  }

  function fingerprint(text) {
    return crypto.createHash('sha256').update(normalize(text)).digest('hex').substring(0, 16);
  }

  // group by fingerprint
  const clusters = new Map();
  for (const block of errorBlocks) {
    const fp = fingerprint(block.raw);
    if (!clusters.has(fp)) {
      clusters.set(fp, {
        fingerprint: fp,
        normalized: normalize(block.raw).substring(0, 300),
        count: 0,
        samples: [],
        firstLine: block.startLine,
      });
    }
    const cluster = clusters.get(fp);
    cluster.count++;
    if (cluster.samples.length < 3) {
      cluster.samples.push(block.raw);
    }
  }

  return Array.from(clusters.values())
    .sort((a, b) => b.count - a.count);
}

/**
 * extractSeverity(logs)
 * Returns: 'critical' | 'high' | 'medium' | 'low'
 */
export function extractSeverity(logs) {
  if (!logs || typeof logs !== 'string') return 'low';

  const hasFatal = /\b(?:FATAL|OOM|OOMKilled|PANIC|SEGFAULT|core dump)\b/i.test(logs);
  if (hasFatal) return 'critical';

  const errorCount = (logs.match(/\bERROR\b/gi) || []).length;
  if (errorCount > 50) return 'critical';
  if (errorCount > 10) return 'high';
  if (errorCount > 0) return 'medium';

  return 'low';
}

/**
 * triageIncident(logs)
 * Orchestrator that returns { timeline, clusters, severity }
 */
export function triageIncident(logs) {
  const timeline = parseTimeline(logs);
  const clusters = clusterErrors(logs);
  const severity = extractSeverity(logs);

  return { timeline, clusters, severity };
}
