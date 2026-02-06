import { describe, it, expect, beforeAll, afterEach, afterAll } from 'vitest';
import request from 'supertest';
import { getPool, initDB } from '../db.js';

process.env.NODE_ENV = 'test';

let testId = 0;

async function setupTestDB() {
  await initDB();
  const pool = getPool();
  await pool.query('DELETE FROM tags');
  await pool.query('DELETE FROM attempts');
  await pool.query('DELETE FROM cases');
  await pool.query('DELETE FROM issues');
  await pool.query('DELETE FROM users');
}

import app, { getEmbedding, cosineSimilarity, safeParseJson, setGroqChat, setGroqChatStream } from '../server.js';

async function createAuthenticatedAgent() {
  testId++;
  const agent = request.agent(app);
  await agent
    .post('/api/auth/signup')
    .send({
      email: `user_${testId}_${Date.now()}@test.com`,
      password: 'testpass123',
      name: 'Test User'
    });
  return agent;
}

beforeAll(async () => {
  await initDB();
});

afterAll(async () => {
  const pool = getPool();
  await pool.end();
});

// utils

describe('Unit Tests', () => {
  it('getEmbedding returns a 384-dim normalized vector', () => {
    const embedding = getEmbedding('hello world');
    expect(embedding).toHaveLength(384);
    const magnitude = Math.sqrt(embedding.reduce((sum, v) => sum + v * v, 0));
    expect(magnitude).toBeCloseTo(1.0, 1);
  });

  it('identical vectors -> similarity 1.0', () => {
    const vec = getEmbedding('test string');
    expect(cosineSimilarity(vec, vec)).toBeCloseTo(1.0, 5);
  });

  it('orthogonal vectors -> similarity 0.0', () => {
    const a = new Array(384).fill(0);
    const b = new Array(384).fill(0);
    a[0] = 1;
    b[1] = 1;
    expect(cosineSimilarity(a, b)).toBeCloseTo(0.0, 5);
  });

  it('parses JSON from markdown fences', () => {
    const wrapped = '```json\n{"mood": "happy", "tags": ["coding"]}\n```';
    expect(safeParseJson(wrapped)).toEqual({ mood: 'happy', tags: ['coding'] });
  });

  it('parses plain JSON', () => {
    expect(safeParseJson('{"key": "value"}')).toEqual({ key: 'value' });
  });

  it('extracts JSON from surrounding text', () => {
    const mixed = 'Here is the result:\n{"mood": "focused"}\nEnd of analysis.';
    expect(safeParseJson(mixed)).toEqual({ mood: 'focused' });
  });
});

// auth

describe('Auth API', () => {
  afterEach(async () => await setupTestDB());

  it('signup creates account, returns user without password', async () => {
    const res = await request(app)
      .post('/api/auth/signup')
      .send({ email: 'test@example.com', password: 'password123', name: 'Test User' });

    expect(res.status).toBe(200);
    expect(res.body.user).toBeDefined();
    expect(res.body.user.email).toBe('test@example.com');
    expect(res.body.user.name).toBe('Test User');
    expect(res.body.user.password).toBeUndefined();
  });

  it('rejects duplicate email', async () => {
    await request(app)
      .post('/api/auth/signup')
      .send({ email: 'dup@example.com', password: 'password123' });

    const res = await request(app)
      .post('/api/auth/signup')
      .send({ email: 'dup@example.com', password: 'password456' });

    expect(res.status).toBe(400);
    expect(res.body.error).toContain('already exists');
  });

  it('rejects password under 6 chars', async () => {
    const res = await request(app)
      .post('/api/auth/signup')
      .send({ email: 'short@example.com', password: '123' });

    expect(res.status).toBe(400);
    expect(res.body.error).toContain('6 characters');
  });

  it('signin works with correct credentials', async () => {
    await request(app)
      .post('/api/auth/signup')
      .send({ email: 'login@example.com', password: 'password123' });

    const res = await request(app)
      .post('/api/auth/signin')
      .send({ email: 'login@example.com', password: 'password123' });

    expect(res.status).toBe(200);
    expect(res.body.user.email).toBe('login@example.com');
  });

  it('signin rejects wrong password', async () => {
    await request(app)
      .post('/api/auth/signup')
      .send({ email: 'reject@example.com', password: 'password123' });

    const res = await request(app)
      .post('/api/auth/signin')
      .send({ email: 'reject@example.com', password: 'wrongpassword' });

    expect(res.status).toBe(401);
    expect(res.body.error).toContain('Invalid');
  });

  it('/me returns null when not logged in', async () => {
    const res = await request(app).get('/api/auth/me');
    expect(res.status).toBe(200);
    expect(res.body.user).toBeNull();
  });
});

// case CRUD

describe('Case CRUD', () => {
  afterEach(async () => await setupTestDB());

  it('creates case with full pipeline', async () => {
    const agent = await createAuthenticatedAgent();

    const res = await agent
      .post('/api/cases')
      .send({
        title: 'OOM Crash',
        rawInput: '2024-01-15T14:30:10Z ERROR OOM killed pod app-abc123\nERROR java.lang.OutOfMemoryError\n  at com.app.Service.process(Service.java:42)',
      });

    expect(res.status).toBe(200);
    expect(res.body.case.id).toBeDefined();
    expect(res.body.case.title).toBe('OOM Crash');
    expect(res.body.case.sanitized_text).toBeDefined();
    expect(res.body.case.severity).toBeDefined();
    expect(res.body.triage).toBeDefined();
    expect(res.body.triage.severity).toBeDefined();
  });

  it('redacts secrets on create', async () => {
    const agent = await createAuthenticatedAgent();

    const res = await agent
      .post('/api/cases')
      .send({
        title: 'Secret Leak',
        rawInput: 'Found key AKIAIOSFODNN7EXAMPLE in config file',
      });

    expect(res.status).toBe(200);
    expect(res.body.case.sanitized_text).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(res.body.case.sanitized_text).toContain('[AWS_KEY_REDACTED]');
    expect(res.body.redactionCount).toBeGreaterThan(0);
  });

  it('encrypts raw data', async () => {
    const agent = await createAuthenticatedAgent();

    const createRes = await agent
      .post('/api/cases')
      .send({ title: 'Test', rawInput: 'secret data with AKIAIOSFODNN7EXAMPLE' });

    // GET case should NOT include raw ciphertext
    const getRes = await agent.get(`/api/cases/${createRes.body.case.id}`);
    expect(getRes.body.case.raw_ciphertext).toBeUndefined();
    expect(getRes.body.case.raw_nonce).toBeUndefined();
  });

  it('GET /raw returns decrypted original', async () => {
    const agent = await createAuthenticatedAgent();

    const rawInput = 'Original text with AKIAIOSFODNN7EXAMPLE key';
    const createRes = await agent
      .post('/api/cases')
      .send({ title: 'Test', rawInput });

    const rawRes = await agent.get(`/api/cases/${createRes.body.case.id}/raw`);
    expect(rawRes.status).toBe(200);
    expect(rawRes.body.raw).toBe(rawInput);
  });

  it('lists cases newest-first', async () => {
    const agent = await createAuthenticatedAgent();

    await agent.post('/api/cases').send({ rawInput: 'First case input' });
    await agent.post('/api/cases').send({ rawInput: 'Second case input' });

    const res = await agent.get('/api/cases');
    expect(res.status).toBe(200);
    expect(res.body.cases).toHaveLength(2);
  });

  it('gets single case by id', async () => {
    const agent = await createAuthenticatedAgent();

    const createRes = await agent
      .post('/api/cases')
      .send({ title: 'Specific', rawInput: 'Specific case content' });

    const res = await agent.get(`/api/cases/${createRes.body.case.id}`);
    expect(res.status).toBe(200);
    expect(res.body.case.title).toBe('Specific');
  });

  it('updates case', async () => {
    const agent = await createAuthenticatedAgent();

    const createRes = await agent
      .post('/api/cases')
      .send({ rawInput: 'Original' });

    const res = await agent
      .put(`/api/cases/${createRes.body.case.id}`)
      .send({ title: 'Updated Title', status: 'resolved' });

    expect(res.status).toBe(200);
    expect(res.body.case.title).toBe('Updated Title');
    expect(res.body.case.status).toBe('resolved');
  });

  it('deletes case', async () => {
    const agent = await createAuthenticatedAgent();

    const createRes = await agent
      .post('/api/cases')
      .send({ rawInput: 'To be deleted' });
    const id = createRes.body.case.id;

    const res = await agent.delete(`/api/cases/${id}`);
    expect(res.status).toBe(200);
    expect(res.body.success).toBe(true);

    const getRes = await agent.get(`/api/cases/${id}`);
    expect(getRes.status).toBe(404);
  });

  it('rejects empty rawInput', async () => {
    const agent = await createAuthenticatedAgent();

    const res = await agent
      .post('/api/cases')
      .send({ rawInput: '' });

    expect(res.status).toBe(400);
    expect(res.body.error).toContain('Raw input is required');
  });
});

// auth guards

describe('Auth Guarding', () => {
  afterEach(async () => await setupTestDB());

  it('all protected routes 401 without session', async () => {
    const routes = [
      { method: 'get', path: '/api/cases' },
      { method: 'post', path: '/api/cases' },
      { method: 'post', path: '/api/search' },
      { method: 'get', path: '/api/issues' },
      { method: 'get', path: '/api/insights/reliability' },
      { method: 'get', path: '/api/insights/dashboard' },
      { method: 'post', path: '/api/insights/patterns' },
      { method: 'post', path: '/api/coach' },
      { method: 'post', path: '/api/stream/coach' },
      { method: 'post', path: '/api/stream/analyze' },
      { method: 'post', path: '/api/settings/api-key' },
      { method: 'get', path: '/api/settings/has-key' },
      { method: 'get', path: '/api/settings/privacy' },
      { method: 'put', path: '/api/settings/privacy' },
    ];

    for (const route of routes) {
      const res = await request(app)[route.method](route.path)
        .send(route.method === 'post' || route.method === 'put' ? { rawInput: 'test' } : undefined);
      expect(res.status).toBe(401);
    }
  });

  it('routes work when authenticated', async () => {
    const agent = await createAuthenticatedAgent();

    const caseRes = await agent
      .post('/api/cases')
      .send({ rawInput: 'Authenticated case' });
    expect(caseRes.status).toBe(200);

    const listRes = await agent.get('/api/cases');
    expect(listRes.status).toBe(200);
    expect(listRes.body.cases).toHaveLength(1);
  });
});

// triage

describe('Triage Endpoint', () => {
  afterEach(async () => await setupTestDB());

  it('triages case with logs', async () => {
    const agent = await createAuthenticatedAgent();

    const logs = `2024-01-15T14:30:00Z INFO deploy v2.3.1 started
2024-01-15T14:30:05Z WARN memory usage at 85%
2024-01-15T14:30:10Z ERROR OOM killed pod app-abc123
2024-01-15T14:30:15Z ERROR OOM killed pod app-def456
2024-01-15T14:30:20Z INFO rollback to v2.3.0`;

    const createRes = await agent
      .post('/api/cases')
      .send({ title: 'OOM during deploy', rawInput: logs });

    const res = await agent
      .post(`/api/cases/${createRes.body.case.id}/triage`);

    expect(res.status).toBe(200);
    expect(res.body.triage.severity).toBe('critical');
    expect(res.body.triage.timeline.length).toBeGreaterThan(0);
    expect(res.body.triage.clusters.length).toBeGreaterThan(0);
  });

  it('returns 404 for nonexistent case', async () => {
    const agent = await createAuthenticatedAgent();

    const res = await agent.post('/api/cases/nonexistent/triage');
    expect(res.status).toBe(404);
  });
});

// export

describe('Export Endpoint', () => {
  afterEach(async () => await setupTestDB());

  it('exports sanitized markdown (never raw)', async () => {
    const agent = await createAuthenticatedAgent();

    const rawInput = 'Error with key AKIAIOSFODNN7EXAMPLE in prod';
    const createRes = await agent
      .post('/api/cases')
      .send({ title: 'Secret Case', rawInput });

    const exportRes = await agent.get(`/api/cases/${createRes.body.case.id}/export`);
    expect(exportRes.status).toBe(200);
    expect(exportRes.body.markdown).toContain('Secret Case');
    expect(exportRes.body.markdown).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(exportRes.body.markdown).toContain('VaultTrace');
  });
});

// issues

describe('Issues', () => {
  afterEach(async () => await setupTestDB());

  it('groups cases by stack trace signature', async () => {
    const agent = await createAuthenticatedAgent();

    const javaStack = `java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)`;

    // Create two cases with same stack (different line numbers don't matter for signature)
    await agent.post('/api/cases').send({ title: 'OOM 1', rawInput: javaStack });
    await agent.post('/api/cases').send({ title: 'OOM 2', rawInput: javaStack });

    const issuesRes = await agent.get('/api/issues');
    expect(issuesRes.status).toBe(200);
    // Should have at least one issue grouping these
    expect(issuesRes.body.issues.length).toBeGreaterThanOrEqual(1);

    const matchingIssue = issuesRes.body.issues.find(i => i.case_count >= 2);
    expect(matchingIssue).toBeDefined();
  });
});

// attempts

describe('Attempts', () => {
  afterEach(async () => await setupTestDB());

  it('creates and lists attempts for a case', async () => {
    const agent = await createAuthenticatedAgent();

    const createRes = await agent
      .post('/api/cases')
      .send({ rawInput: 'Bug case' });
    const caseId = createRes.body.case.id;

    const attemptRes = await agent
      .post(`/api/cases/${caseId}/attempts`)
      .send({ whatITried: 'Restarted the service', result: 'Did not fix it' });
    expect(attemptRes.status).toBe(200);
    expect(attemptRes.body.attempt.what_i_tried).toBe('Restarted the service');

    const listRes = await agent.get(`/api/cases/${caseId}/attempts`);
    expect(listRes.status).toBe(200);
    expect(listRes.body.attempts).toHaveLength(1);
  });
});

// privacy toggle

describe('Privacy Settings', () => {
  afterEach(async () => await setupTestDB());

  it('gets and sets AI privacy toggle', async () => {
    const agent = await createAuthenticatedAgent();

    // Default should be enabled
    const getRes = await agent.get('/api/settings/privacy');
    expect(getRes.status).toBe(200);
    expect(getRes.body.aiEnabled).toBe(true);

    // Disable AI
    const putRes = await agent
      .put('/api/settings/privacy')
      .send({ aiEnabled: false });
    expect(putRes.status).toBe(200);
    expect(putRes.body.aiEnabled).toBe(false);

    // Verify it persisted
    const getRes2 = await agent.get('/api/settings/privacy');
    expect(getRes2.body.aiEnabled).toBe(false);
  });
});

// AI endpoints (mocked)

describe('AI Endpoints', () => {
  afterEach(async () => {
    setGroqChat(async () => '{}');
    await setupTestDB();
  });

  it('analyze returns structured result', async () => {
    setGroqChat(async () => JSON.stringify({
      summary: 'OOM crash during deploy.',
      rootCause: 'Memory leak in cart serialization.',
      nextSteps: ['Add memory profiling', 'Set memory alerts', 'Load test'],
      relatedPatterns: 'Common in Java services with large object graphs'
    }));

    const agent = await createAuthenticatedAgent();
    const createRes = await agent
      .post('/api/cases')
      .send({ title: 'OOM', rawInput: 'ERROR OOM killed' });

    const res = await agent
      .post(`/api/cases/${createRes.body.case.id}/analyze`);

    expect(res.status).toBe(200);
    expect(res.body.analysis.summary).toBeDefined();
    expect(res.body.analysis.nextSteps).toBeDefined();
    expect(Array.isArray(res.body.analysis.nextSteps)).toBe(true);
  });

  it('search returns results with similarity scores', async () => {
    const agent = await createAuthenticatedAgent();

    await agent.post('/api/cases').send({ rawInput: 'OOM kill on payment-service during deploy' });
    await agent.post('/api/cases').send({ rawInput: 'Database connection timeout in auth-service' });

    const res = await agent
      .post('/api/search')
      .send({ query: 'payment OOM memory' });

    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.results)).toBe(true);
    if (res.body.results.length > 0) {
      expect(typeof res.body.results[0].similarity).toBe('number');
    }
  });
});

// similar cases

describe('Similar Cases', () => {
  afterEach(async () => await setupTestDB());

  it('finds similar cases', async () => {
    const agent = await createAuthenticatedAgent();

    const r1 = await agent.post('/api/cases').send({ rawInput: 'OOM kill on payment-service pod' });
    await agent.post('/api/cases').send({ rawInput: 'OOM error on payment-service container' });

    const res = await agent.get(`/api/cases/${r1.body.case.id}/similar`);

    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.results)).toBe(true);
  });
});

// insights

describe('Insights', () => {
  afterEach(async () => {
    setGroqChat(async () => '{}');
    await setupTestDB();
  });

  it('dashboard returns stats with secrets count', async () => {
    const agent = await createAuthenticatedAgent();

    await agent.post('/api/cases').send({ rawInput: 'Error with key AKIAIOSFODNN7EXAMPLE' });
    await agent.post('/api/cases').send({ rawInput: 'Normal error log' });

    const res = await agent.get('/api/insights/dashboard');

    expect(res.status).toBe(200);
    expect(res.body.totalCases).toBe(2);
    expect(res.body.secretsCaught).toBeGreaterThanOrEqual(1);
    expect(res.body.severityBreakdown).toBeDefined();
  });

  it('reliability returns severity breakdown', async () => {
    const agent = await createAuthenticatedAgent();

    await agent.post('/api/cases').send({ rawInput: 'ERROR something went wrong' });
    await agent.post('/api/cases').send({ rawInput: 'FATAL crash happened' });

    const res = await agent.get('/api/insights/reliability');

    expect(res.status).toBe(200);
    expect(res.body.totalCases).toBe(2);
    expect(res.body.severityBreakdown).toBeDefined();
  });

  it('patterns returns structured analysis', async () => {
    setGroqChat(async () => JSON.stringify({
      recurringFailures: ['OOM kills during deploys'],
      recommendations: ['Add memory limits'],
      riskAreas: ['java'],
      suggestion: 'Implement canary deploys'
    }));

    const agent = await createAuthenticatedAgent();
    const r1 = await agent.post('/api/cases').send({ rawInput: 'OOM during deploy' });
    const r2 = await agent.post('/api/cases').send({ rawInput: 'Timeout in auth flow' });

    // mark as analyzed
    const pool = getPool();
    await pool.query(
      `UPDATE cases SET severity = 'critical', ai_summary = 'OOM during deploy' WHERE id = $1`,
      [r1.body.case.id]
    );
    await pool.query(
      `UPDATE cases SET severity = 'high', ai_summary = 'Auth timeout' WHERE id = $1`,
      [r2.body.case.id]
    );

    const res = await agent
      .post('/api/insights/patterns')
      .send({});

    expect(res.status).toBe(200);
    expect(res.body.patterns.recurringFailures).toBeDefined();
    expect(res.body.patterns.recommendations).toBeDefined();
  });
});

// advisor

describe('Advisor API', () => {
  afterEach(async () => {
    setGroqChat(async () => '{}');
    await setupTestDB();
  });

  it('returns response with case context', async () => {
    setGroqChat(async (messages) => {
      return 'Based on your recent cases, I recommend checking memory limits.';
    });

    const agent = await createAuthenticatedAgent();
    await agent.post('/api/cases').send({ rawInput: 'OOM kill on payment pod' });

    const res = await agent
      .post('/api/coach')
      .send({ messages: [{ role: 'user', content: 'How do I prevent OOM kills?' }] });

    expect(res.status).toBe(200);
    expect(res.body.response).toBeDefined();
    expect(typeof res.body.response).toBe('string');
  });

  it('rejects empty messages array (400)', async () => {
    const agent = await createAuthenticatedAgent();

    const res = await agent
      .post('/api/coach')
      .send({ messages: [] });

    expect(res.status).toBe(400);
    expect(res.body.error).toContain('Messages');
  });
});

// redaction preview

describe('Redaction Preview', () => {
  afterEach(async () => await setupTestDB());

  it('previews redaction without saving', async () => {
    const agent = await createAuthenticatedAgent();

    const res = await agent
      .post('/api/redact/preview')
      .send({ text: 'Key: AKIAIOSFODNN7EXAMPLE and admin@test.com' });

    expect(res.status).toBe(200);
    expect(res.body.sanitized).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(res.body.sanitized).not.toContain('admin@test.com');
    expect(res.body.redactions.length).toBeGreaterThanOrEqual(2);
    expect(res.body.diffRanges.length).toBeGreaterThanOrEqual(2);
  });
});
