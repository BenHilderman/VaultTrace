import { describe, it, expect } from 'vitest';
import { parseTimeline, clusterErrors, extractSeverity, triageIncident } from '../triage.js';

describe('parseTimeline', () => {
  it('extracts ISO 8601 timestamps', () => {
    const logs = `2024-01-15T14:30:00.000Z INFO Server started
2024-01-15T14:30:05.000Z ERROR Connection refused to db-primary
2024-01-15T14:30:10.000Z WARN Retry attempt 1/3`;

    const timeline = parseTimeline(logs);
    expect(timeline).toHaveLength(3);
    expect(timeline[0].severity).toBe('info');
    expect(timeline[1].severity).toBe('error');
    expect(timeline[2].severity).toBe('warning');
    expect(timeline[0].timestamp).toContain('2024-01-15');
  });

  it('extracts YYYY-MM-DD HH:MM:SS timestamps', () => {
    const logs = `2024-01-15 14:30:00 ERROR OOM killed process 1234
2024-01-15 14:31:00 INFO Pod restarted`;

    const timeline = parseTimeline(logs);
    expect(timeline).toHaveLength(2);
    expect(timeline[0].severity).toBe('critical');
    expect(timeline[1].severity).toBe('info');
  });

  it('extracts syslog timestamps', () => {
    const logs = `Jan 15 14:30:00 app ERROR Something broke
Jan 15 14:30:05 app WARN Degraded mode`;

    const timeline = parseTimeline(logs);
    expect(timeline).toHaveLength(2);
    expect(timeline[0].severity).toBe('error');
    expect(timeline[1].severity).toBe('warning');
  });

  it('deduplicates events within 1-second windows', () => {
    const logs = `2024-01-15T14:30:00.000Z ERROR Connection refused
2024-01-15T14:30:00.500Z ERROR Connection refused
2024-01-15T14:30:05.000Z ERROR Connection refused`;

    const timeline = parseTimeline(logs);
    // first two are within 1s and same line => deduped to 1, third is 5s later => kept
    expect(timeline).toHaveLength(2);
  });

  it('returns empty array for null/empty input', () => {
    expect(parseTimeline(null)).toEqual([]);
    expect(parseTimeline('')).toEqual([]);
  });

  it('classifies deploy and performance events', () => {
    const logs = `2024-01-15T14:30:00Z deploying v2.3.1
2024-01-15T14:30:01Z timeout waiting for health check
2024-01-15T14:30:02Z rollback initiated`;

    const timeline = parseTimeline(logs);
    expect(timeline.some(e => e.severity === 'deploy')).toBe(true);
    expect(timeline.some(e => e.severity === 'performance')).toBe(true);
  });
});

describe('clusterErrors', () => {
  it('groups identical errors by fingerprint', () => {
    const logs = `2024-01-15T14:30:00Z ERROR java.lang.NullPointerException
  at com.app.Service.process(Service.java:42)
  at com.app.Handler.handle(Handler.java:88)
2024-01-15T14:30:05Z ERROR java.lang.NullPointerException
  at com.app.Service.process(Service.java:42)
  at com.app.Handler.handle(Handler.java:88)
2024-01-15T14:30:10Z ERROR java.lang.OutOfMemoryError
  at com.app.Cache.load(Cache.java:100)`;

    const clusters = clusterErrors(logs);
    expect(clusters.length).toBeGreaterThanOrEqual(2);
    const npe = clusters.find(c => c.normalized.includes('NullPointerException'));
    expect(npe).toBeDefined();
    expect(npe.count).toBe(2);
  });

  it('normalizes addresses and UUIDs', () => {
    const logs = `ERROR failed at 0x7fff5fbff8c0 for request abc12345-def6-7890-abcd-ef1234567890
ERROR failed at 0xdeadbeef for request 11111111-2222-3333-4444-555555555555`;

    const clusters = clusterErrors(logs);
    // both should normalize to same fingerprint
    expect(clusters).toHaveLength(1);
    expect(clusters[0].count).toBe(2);
  });

  it('keeps at most 3 samples per cluster', () => {
    const lines = Array.from({ length: 10 }, (_, i) =>
      `ERROR same error repeated line ${i}`
    ).join('\n');

    const clusters = clusterErrors(lines);
    expect(clusters[0].samples.length).toBeLessThanOrEqual(3);
  });

  it('returns empty array for null input', () => {
    expect(clusterErrors(null)).toEqual([]);
  });
});

describe('extractSeverity', () => {
  it('returns critical for FATAL/OOM', () => {
    expect(extractSeverity('FATAL: process killed')).toBe('critical');
    expect(extractSeverity('OOMKilled by kernel')).toBe('critical');
  });

  it('returns critical for >50 errors', () => {
    const logs = Array(51).fill('ERROR something failed').join('\n');
    expect(extractSeverity(logs)).toBe('critical');
  });

  it('returns high for >10 errors', () => {
    const logs = Array(15).fill('ERROR something').join('\n');
    expect(extractSeverity(logs)).toBe('high');
  });

  it('returns medium for any errors', () => {
    expect(extractSeverity('one ERROR here')).toBe('medium');
  });

  it('returns low for no errors', () => {
    expect(extractSeverity('INFO everything is fine')).toBe('low');
    expect(extractSeverity(null)).toBe('low');
  });
});

describe('triageIncident', () => {
  it('returns timeline + clusters + severity', () => {
    const logs = `2024-01-15T14:30:00Z INFO deploy v2.3.1 started
2024-01-15T14:30:05Z WARN memory usage high
2024-01-15T14:30:10Z ERROR OOM killed pod app-abc123
2024-01-15T14:30:15Z ERROR OOM killed pod app-def456
2024-01-15T14:30:20Z INFO rollback to v2.3.0`;

    const result = triageIncident(logs);
    expect(result.timeline.length).toBeGreaterThan(0);
    expect(result.clusters.length).toBeGreaterThan(0);
    expect(result.severity).toBe('critical');
  });
});
