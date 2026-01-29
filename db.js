// VaultTrace — Database layer
// PostgreSQL connection, schema, migrations, and CRUD for cases, issues, attempts, tags.

import pg from 'pg';
import crypto from 'crypto';

const { Pool } = pg;

let pool;

export function getPool() {
  if (!pool) {
    const ssl = process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : false;
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl,
    });
  }
  return pool;
}

export async function initDB() {
  const p = getPool();

  await p.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      name TEXT,
      password TEXT NOT NULL,
      api_key TEXT,
      ai_enabled BOOLEAN DEFAULT true,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await p.query(`
    CREATE TABLE IF NOT EXISTS issues (
      id TEXT PRIMARY KEY,
      signature TEXT UNIQUE NOT NULL,
      title TEXT,
      case_count INTEGER DEFAULT 0,
      first_seen TIMESTAMPTZ DEFAULT NOW(),
      last_seen TIMESTAMPTZ DEFAULT NOW(),
      top_tags_json TEXT,
      language TEXT,
      category TEXT
    )
  `);

  await p.query(`
    CREATE TABLE IF NOT EXISTS cases (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT DEFAULT 'Untitled Case',
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      language TEXT,
      category TEXT,
      severity TEXT,
      status TEXT DEFAULT 'open',
      signature TEXT,
      issue_id TEXT REFERENCES issues(id) ON DELETE SET NULL,
      sanitized_text TEXT,
      raw_ciphertext BYTEA,
      raw_nonce BYTEA,
      redaction_summary_json TEXT,
      ai_summary TEXT,
      ai_next_steps_json TEXT,
      environment_json TEXT,
      derived JSONB,
      embedding JSONB
    )
  `);

  await p.query(`
    CREATE TABLE IF NOT EXISTS attempts (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
      what_i_tried TEXT NOT NULL,
      result TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  await p.query(`
    CREATE TABLE IF NOT EXISTS tags (
      id TEXT PRIMARY KEY,
      case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
      tag TEXT NOT NULL
    )
  `);

  // Create index on signature for fast lookups
  await p.query(`CREATE INDEX IF NOT EXISTS idx_cases_signature ON cases(signature)`);
  await p.query(`CREATE INDEX IF NOT EXISTS idx_cases_user_id ON cases(user_id)`);
  await p.query(`CREATE INDEX IF NOT EXISTS idx_issues_signature ON issues(signature)`);

  // Add ai_enabled column to users if it doesn't exist
  await p.query(`
    DO $$ BEGIN
      ALTER TABLE users ADD COLUMN IF NOT EXISTS ai_enabled BOOLEAN DEFAULT true;
    EXCEPTION WHEN duplicate_column THEN NULL;
    END $$
  `);

  // Add totp_secret column for 2FA
  await p.query(`
    DO $$ BEGIN
      ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_secret TEXT;
    EXCEPTION WHEN duplicate_column THEN NULL;
    END $$
  `);

  // Project contexts table (Phase 4)
  await p.query(`
    CREATE TABLE IF NOT EXISTS project_contexts (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      label TEXT NOT NULL,
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

  // Phase 2: triage context on cases
  await p.query(`
    DO $$ BEGIN
      ALTER TABLE cases ADD COLUMN IF NOT EXISTS triage_context_json TEXT;
    EXCEPTION WHEN duplicate_column THEN NULL;
    END $$
  `);

  // Phase 2: enhanced experiments
  await p.query(`
    DO $$ BEGIN
      ALTER TABLE attempts ADD COLUMN IF NOT EXISTS expected_result TEXT;
      ALTER TABLE attempts ADD COLUMN IF NOT EXISTS log_snippet TEXT;
    EXCEPTION WHEN duplicate_column THEN NULL;
    END $$
  `);

  await migrateDB();
}

async function migrateDB() {
  const p = getPool();

  // Migrate old entries → incidents if entries table exists
  const { rows: entriesCheck } = await p.query(`
    SELECT EXISTS (
      SELECT FROM information_schema.tables WHERE table_name = 'entries'
    ) AS exists
  `);
  if (entriesCheck[0].exists) {
    // First ensure incidents table exists for intermediate migration
    await p.query(`
      CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title TEXT DEFAULT 'Untitled Incident',
        description TEXT NOT NULL,
        service TEXT,
        env TEXT,
        logs TEXT,
        started_at TIMESTAMPTZ,
        ended_at TIMESTAMPTZ,
        severity TEXT,
        severity_auto TEXT,
        status TEXT DEFAULT 'open',
        ai_summary TEXT,
        postmortem TEXT,
        triaged_at TIMESTAMPTZ,
        derived JSONB,
        notes TEXT,
        tags JSONB,
        embedding JSONB,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
      )
    `);
    await p.query(`
      INSERT INTO incidents (id, user_id, title, description, severity_auto, tags, ai_summary, postmortem, triaged_at, embedding, created_at, updated_at)
      SELECT id, user_id, title, content, mood, tags, summary, encouragement, analyzed_at, embedding, created_at, updated_at
      FROM entries
      ON CONFLICT (id) DO NOTHING
    `);
    await p.query('DROP TABLE IF EXISTS entries');
  }

  // Migrate incidents → cases
  const { rows: incidentsCheck } = await p.query(`
    SELECT EXISTS (
      SELECT FROM information_schema.tables WHERE table_name = 'incidents'
    ) AS exists
  `);
  if (incidentsCheck[0].exists) {
    await migrateIncidentsToCases();
  }
}

async function migrateIncidentsToCases() {
  const p = getPool();
  // Copy incidents into cases table
  await p.query(`
    INSERT INTO cases (id, user_id, title, created_at, updated_at, severity, status, sanitized_text, ai_summary, derived, embedding)
    SELECT
      id, user_id, title, created_at, updated_at, severity, status,
      COALESCE(description, '') || CASE WHEN logs IS NOT NULL THEN E'\n\n--- Logs ---\n' || logs ELSE '' END,
      ai_summary, derived, embedding
    FROM incidents
    ON CONFLICT (id) DO NOTHING
  `);
  await p.query('DROP TABLE IF EXISTS incidents');
}

// ==================== USERS ====================

export async function findUserByEmail(email) {
  const { rows } = await getPool().query(
    'SELECT * FROM users WHERE email = $1', [email]
  );
  return rows[0] || null;
}

export async function createUser({ id, email, name, password }) {
  const { rows } = await getPool().query(
    `INSERT INTO users (id, email, name, password) VALUES ($1, $2, $3, $4)
     RETURNING id, email, name, created_at`,
    [id, email, name, password]
  );
  return rows[0];
}

export async function findUserById(id) {
  const { rows } = await getPool().query(
    'SELECT * FROM users WHERE id = $1', [id]
  );
  return rows[0] || null;
}

export async function setUserApiKey(userId, apiKey) {
  await getPool().query(
    'UPDATE users SET api_key = $1 WHERE id = $2',
    [apiKey, userId]
  );
}

export async function getUserApiKey(userId) {
  const { rows } = await getPool().query(
    'SELECT api_key FROM users WHERE id = $1', [userId]
  );
  return rows[0]?.api_key || null;
}

export async function setUserAIEnabled(userId, enabled) {
  await getPool().query(
    'UPDATE users SET ai_enabled = $1 WHERE id = $2',
    [enabled, userId]
  );
}

export async function setUserTotpSecret(userId, secret) {
  await getPool().query(
    'UPDATE users SET totp_secret = $1 WHERE id = $2',
    [secret, userId]
  );
}

export async function getUserAIEnabled(userId) {
  const { rows } = await getPool().query(
    'SELECT ai_enabled FROM users WHERE id = $1', [userId]
  );
  return rows[0]?.ai_enabled !== false; // default true
}

// ==================== CASES ====================

const CASE_COLS = `id, user_id, title, created_at, updated_at, language, category, severity, status,
  signature, issue_id, sanitized_text, raw_ciphertext, raw_nonce,
  redaction_summary_json, ai_summary, ai_next_steps_json,
  environment_json, derived, embedding, triage_context_json`;

export async function createCase({
  id, userId, title, sanitizedText, rawCiphertext, rawNonce,
  redactionSummary, signature, issueId, language, category,
  severity, environment, derived, embedding, triageContext
}) {
  const { rows } = await getPool().query(
    `INSERT INTO cases (id, user_id, title, sanitized_text, raw_ciphertext, raw_nonce,
      redaction_summary_json, signature, issue_id, language, category,
      severity, environment_json, derived, embedding, triage_context_json)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
     RETURNING ${CASE_COLS}`,
    [id, userId, title, sanitizedText,
     rawCiphertext || null, rawNonce || null,
     redactionSummary ? JSON.stringify(redactionSummary) : null,
     signature || null, issueId || null, language || null, category || null,
     severity || null, environment ? JSON.stringify(environment) : null,
     derived ? JSON.stringify(derived) : null,
     embedding ? JSON.stringify(embedding) : null,
     triageContext ? JSON.stringify(triageContext) : null]
  );
  return rows[0];
}

export async function getCases(userId, { language, category, severity, hasSecrets, search } = {}) {
  let query = `SELECT ${CASE_COLS} FROM cases WHERE user_id = $1`;
  const params = [userId];
  let idx = 2;

  if (language) {
    query += ` AND language = $${idx++}`;
    params.push(language);
  }
  if (category) {
    query += ` AND category = $${idx++}`;
    params.push(category);
  }
  if (severity) {
    query += ` AND severity = $${idx++}`;
    params.push(severity);
  }
  if (hasSecrets === 'true' || hasSecrets === true) {
    query += ` AND redaction_summary_json IS NOT NULL AND redaction_summary_json != '[]'`;
  }
  if (search) {
    query += ` AND (sanitized_text ILIKE $${idx} OR title ILIKE $${idx})`;
    params.push(`%${search}%`);
    idx++;
  }
  query += ' ORDER BY created_at DESC';
  const { rows } = await getPool().query(query, params);
  return rows;
}

export async function getCaseById(userId, caseId) {
  const { rows } = await getPool().query(
    `SELECT ${CASE_COLS} FROM cases WHERE id = $1 AND user_id = $2`,
    [caseId, userId]
  );
  return rows[0] || null;
}

export async function updateCase(userId, caseId, fields) {
  const sets = [];
  const vals = [];
  let idx = 1;

  const fieldMap = {
    title: 'title',
    sanitizedText: 'sanitized_text',
    severity: 'severity',
    status: 'status',
    language: 'language',
    category: 'category',
    signature: 'signature',
    issueId: 'issue_id',
  };

  for (const [jsKey, dbKey] of Object.entries(fieldMap)) {
    if (fields[jsKey] !== undefined) {
      sets.push(`${dbKey} = $${idx++}`);
      vals.push(fields[jsKey]);
    }
  }

  if (fields.embedding !== undefined) {
    sets.push(`embedding = $${idx++}`);
    vals.push(JSON.stringify(fields.embedding));
  }
  if (fields.environment !== undefined) {
    sets.push(`environment_json = $${idx++}`);
    vals.push(JSON.stringify(fields.environment));
  }

  if (sets.length === 0) return getCaseById(userId, caseId);

  sets.push(`updated_at = NOW()`);
  vals.push(caseId, userId);

  const { rows } = await getPool().query(
    `UPDATE cases SET ${sets.join(', ')} WHERE id = $${idx++} AND user_id = $${idx}
     RETURNING ${CASE_COLS}`,
    vals
  );
  return rows[0] || null;
}

export async function deleteCase(userId, caseId) {
  const { rowCount } = await getPool().query(
    'DELETE FROM cases WHERE id = $1 AND user_id = $2',
    [caseId, userId]
  );
  return rowCount > 0;
}

export async function updateCaseAI(userId, caseId, { aiSummary, aiNextSteps }) {
  const sets = ['updated_at = NOW()'];
  const vals = [];
  let idx = 1;
  if (aiSummary !== undefined) {
    sets.push(`ai_summary = $${idx++}`);
    vals.push(aiSummary);
  }
  if (aiNextSteps !== undefined) {
    sets.push(`ai_next_steps_json = $${idx++}`);
    vals.push(JSON.stringify(aiNextSteps));
  }
  vals.push(caseId, userId);
  const { rows } = await getPool().query(
    `UPDATE cases SET ${sets.join(', ')} WHERE id = $${idx++} AND user_id = $${idx}
     RETURNING ${CASE_COLS}`,
    vals
  );
  return rows[0] || null;
}

export async function updateCaseDerived(userId, caseId, { derived, severity }) {
  const { rows } = await getPool().query(
    `UPDATE cases SET derived = $1, severity = $2, updated_at = NOW()
     WHERE id = $3 AND user_id = $4
     RETURNING ${CASE_COLS}`,
    [JSON.stringify(derived), severity, caseId, userId]
  );
  return rows[0] || null;
}

export async function getCasesWithEmbeddings(userId) {
  const { rows } = await getPool().query(
    `SELECT id, title, sanitized_text, language, category, severity, status, ai_summary, derived, created_at, embedding
     FROM cases WHERE user_id = $1 AND embedding IS NOT NULL`,
    [userId]
  );
  return rows;
}

export async function searchCases(userId, query, filters = {}) {
  return getCases(userId, { ...filters, search: query });
}

export async function getAnalyzedCases(userId) {
  const { rows } = await getPool().query(
    `SELECT id, title, sanitized_text, language, category, severity, ai_summary, derived, created_at
     FROM cases WHERE user_id = $1 AND (derived IS NOT NULL OR ai_summary IS NOT NULL)
     ORDER BY created_at DESC`,
    [userId]
  );
  return rows;
}

// ==================== ISSUES ====================

export async function findOrCreateIssue(signature, title, language, category) {
  const p = getPool();
  // Try to find existing
  const { rows: existing } = await p.query(
    'SELECT * FROM issues WHERE signature = $1', [signature]
  );
  if (existing.length > 0) {
    // Update case_count and last_seen
    const { rows } = await p.query(
      `UPDATE issues SET case_count = case_count + 1, last_seen = NOW()
       WHERE signature = $1 RETURNING *`,
      [signature]
    );
    return rows[0];
  }

  const id = crypto.randomUUID();
  const { rows } = await p.query(
    `INSERT INTO issues (id, signature, title, case_count, language, category)
     VALUES ($1, $2, $3, 1, $4, $5) RETURNING *`,
    [id, signature, title || 'Untitled Issue', language || null, category || null]
  );
  return rows[0];
}

export async function getIssues(userId) {
  const { rows } = await getPool().query(
    `SELECT DISTINCT i.* FROM issues i
     INNER JOIN cases c ON c.issue_id = i.id
     WHERE c.user_id = $1
     ORDER BY i.case_count DESC, i.last_seen DESC`,
    [userId]
  );
  return rows;
}

export async function getIssueById(issueId) {
  const { rows } = await getPool().query(
    'SELECT * FROM issues WHERE id = $1', [issueId]
  );
  return rows[0] || null;
}

export async function getCasesByIssueId(issueId) {
  const { rows } = await getPool().query(
    `SELECT ${CASE_COLS} FROM cases WHERE issue_id = $1 ORDER BY created_at DESC`,
    [issueId]
  );
  return rows;
}

// ==================== ATTEMPTS ====================

export async function createAttempt({ id, caseId, whatITried, result, expectedResult, logSnippet }) {
  const { rows } = await getPool().query(
    `INSERT INTO attempts (id, case_id, what_i_tried, result, expected_result, log_snippet)
     VALUES ($1, $2, $3, $4, $5, $6) RETURNING *`,
    [id, caseId, whatITried, result || null, expectedResult || null, logSnippet || null]
  );
  return rows[0];
}

export async function getAttempts(caseId) {
  const { rows } = await getPool().query(
    'SELECT * FROM attempts WHERE case_id = $1 ORDER BY created_at ASC',
    [caseId]
  );
  return rows;
}

// ==================== TAGS ====================

export async function addTag(caseId, tag) {
  const id = crypto.randomUUID();
  const { rows } = await getPool().query(
    `INSERT INTO tags (id, case_id, tag) VALUES ($1, $2, $3) RETURNING *`,
    [id, caseId, tag]
  );
  return rows[0];
}

export async function getTagsForCase(caseId) {
  const { rows } = await getPool().query(
    'SELECT * FROM tags WHERE case_id = $1 ORDER BY id',
    [caseId]
  );
  return rows;
}

// ==================== PROJECT CONTEXTS ====================

export async function createProjectContext({ id, userId, label, content }) {
  const { rows } = await getPool().query(
    `INSERT INTO project_contexts (id, user_id, label, content) VALUES ($1, $2, $3, $4) RETURNING *`,
    [id, userId, label, content]
  );
  return rows[0];
}

export async function getProjectContexts(userId) {
  const { rows } = await getPool().query(
    'SELECT * FROM project_contexts WHERE user_id = $1 ORDER BY created_at DESC',
    [userId]
  );
  return rows;
}

export async function deleteProjectContext(userId, contextId) {
  const { rowCount } = await getPool().query(
    'DELETE FROM project_contexts WHERE id = $1 AND user_id = $2',
    [contextId, userId]
  );
  return rowCount > 0;
}

// ==================== SETTINGS ====================

export async function getConfig(key) {
  const p = getPool();
  // Ensure config table exists
  await p.query(`
    CREATE TABLE IF NOT EXISTS config (
      key TEXT PRIMARY KEY,
      value TEXT
    )
  `);
  const { rows } = await p.query(
    'SELECT value FROM config WHERE key = $1', [key]
  );
  return rows[0]?.value || null;
}

export async function setConfig(key, value) {
  const p = getPool();
  await p.query(`
    CREATE TABLE IF NOT EXISTS config (
      key TEXT PRIMARY KEY,
      value TEXT
    )
  `);
  await p.query(
    `INSERT INTO config (key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO UPDATE SET value = $2`,
    [key, value]
  );
}
