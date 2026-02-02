// VaultTrace — Secure Debug Vault
// Privacy-first encrypted case file system for debugging.

import express from 'express';
import session from 'express-session';
import connectPgSimple from 'connect-pg-simple';
import bcrypt from 'bcryptjs';
import crypto from 'crypto';
import rateLimit from 'express-rate-limit';
import * as OTPAuth from 'otpauth';
import QRCode from 'qrcode';
import Groq from 'groq-sdk';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  getPool, initDB,
  findUserByEmail, createUser, findUserById, setUserApiKey, getUserApiKey,
  setUserAIEnabled, getUserAIEnabled, setUserTotpSecret,
  createCase as dbCreateCase, getCases as dbGetCases,
  getCaseById as dbGetCaseById, updateCase as dbUpdateCase,
  deleteCase as dbDeleteCase, getCasesWithEmbeddings,
  updateCaseDerived, updateCaseAI, getAnalyzedCases,
  findOrCreateIssue, getIssues as dbGetIssues, getIssueById as dbGetIssueById,
  getCasesByIssueId,
  createAttempt as dbCreateAttempt, getAttempts as dbGetAttempts,
  addTag, getTagsForCase,
  searchCases as dbSearchCases,
  createProjectContext as dbCreateProjectContext,
  getProjectContexts as dbGetProjectContexts,
  deleteProjectContext as dbDeleteProjectContext,
} from './db.js';
import { triageIncident } from './triage.js';
import { redact } from './redact.js';
import { encryptRecord, decryptRecord, encryptApiKey, decryptApiKey } from './vault.js';
import { computeSignature, extractLanguage, extractErrorType } from './signature.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

const FREE_MODEL = 'llama-3.1-8b-instant';
const PREMIUM_MODEL = 'llama-3.1-70b-versatile';

function makeGroqClient(apiKey) {
  return new Groq({ apiKey: apiKey || '' });
}

// swappable for tests
let _groqChat = async (messages, options = {}) => {
  const groq = makeGroqClient(options._apiKey);
  const completion = await groq.chat.completions.create({
    model: options.model || FREE_MODEL,
    messages,
    temperature: options.temperature || 0.3,
    max_tokens: options.max_tokens || 1024,
  });
  return completion.choices[0]?.message?.content || '';
};

export function setGroqChat(fn) {
  _groqChat = fn;
}

let _groqChatStream = async function* (messages, options = {}) {
  const groq = makeGroqClient(options._apiKey);
  const stream = await groq.chat.completions.create({
    model: options.model || FREE_MODEL,
    messages,
    temperature: options.temperature || 0.3,
    max_tokens: options.max_tokens || 1024,
    stream: true,
  });
  for await (const chunk of stream) {
    const token = chunk.choices[0]?.delta?.content;
    if (token) yield token;
  }
};

export function setGroqChatStream(fn) {
  _groqChatStream = fn;
}

export async function* groqChatStream(messages, options = {}) {
  yield* _groqChatStream(messages, options);
}

async function resolveAI(userId) {
  const storedKey = await getUserApiKey(userId);
  if (storedKey) {
    const userKey = decryptApiKey(storedKey);
    return { apiKey: userKey, model: PREMIUM_MODEL };
  }
  return { apiKey: process.env.GROQ_API_KEY || '', model: FREE_MODEL };
}

// SSE helpers
function initSSE(res) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
  return {
    sendToken(token) { res.write(`data: ${JSON.stringify({ token })}\n\n`); },
    sendJson(obj) { res.write(`data: ${JSON.stringify(obj)}\n\n`); },
    done() { res.write('data: [DONE]\n\n'); res.end(); },
    error(msg) { res.write(`data: ${JSON.stringify({ error: msg })}\n\n`); res.end(); },
  };
}

if (process.env.NODE_ENV === 'production') {
  app.set('trust proxy', 1);
}

app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public'), {
  setHeaders: (res) => {
    res.setHeader('Cache-Control', 'no-cache, must-revalidate');
  }
}));

const sessionConfig = {
  secret: process.env.SESSION_SECRET || 'vaulttrace-dev-secret-change-in-prod',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    sameSite: 'lax',
    maxAge: 7 * 24 * 60 * 60 * 1000,
  },
};

if (process.env.DATABASE_URL && process.env.NODE_ENV !== 'test') {
  const PgSession = connectPgSimple(session);
  sessionConfig.store = new PgSession({
    pool: getPool(),
    createTableIfMissing: true,
  });
}

app.use(session(sessionConfig));

// trigram embeddings for similarity search
export function getEmbedding(text) {
  const normalized = text.toLowerCase().replace(/[^a-z0-9 ]/g, '');
  const dim = 384;
  const vector = new Array(dim).fill(0);

  for (let i = 0; i < normalized.length - 2; i++) {
    const trigram = normalized.substring(i, i + 3);
    let hash = 0;
    for (let j = 0; j < trigram.length; j++) {
      hash = ((hash << 5) - hash + trigram.charCodeAt(j)) | 0;
    }
    const index = Math.abs(hash) % dim;
    vector[index] += 1;
  }

  const magnitude = Math.sqrt(vector.reduce((sum, v) => sum + v * v, 0));
  if (magnitude > 0) {
    for (let i = 0; i < dim; i++) {
      vector[i] /= magnitude;
    }
  }

  return vector;
}

export function cosineSimilarity(a, b) {
  if (a.length !== b.length) return 0;
  let dot = 0, magA = 0, magB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    magA += a[i] * a[i];
    magB += b[i] * b[i];
  }
  const denom = Math.sqrt(magA) * Math.sqrt(magB);
  return denom === 0 ? 0 : dot / denom;
}

export function safeParseJson(text) {
  try {
    return JSON.parse(text);
  } catch (e) {
    const jsonMatch = text.match(/```(?:json)?\s*([\s\S]*?)```/);
    if (jsonMatch) {
      try { return JSON.parse(jsonMatch[1].trim()); } catch {}
    }
    const objMatch = text.match(/\{[\s\S]*\}/);
    if (objMatch) {
      try { return JSON.parse(objMatch[0]); } catch {}
    }
    const arrMatch = text.match(/\[[\s\S]*\]/);
    if (arrMatch) {
      try { return JSON.parse(arrMatch[0]); } catch {}
    }
    return null;
  }
}

export async function groqChat(messages, options = {}) {
  return _groqChat(messages, options);
}

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  next();
}

app.get('/health', (req, res) => res.json({ status: 'ok' }));

// ==================== AUTH ====================

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10,
  message: { error: 'Too many attempts. Try again in 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

// In-memory failed login tracking (resets on restart — fine for single-instance)
const failedLogins = new Map();
const MAX_FAILED = 5;
const LOCKOUT_MS = 15 * 60 * 1000;

function checkLockout(email) {
  const record = failedLogins.get(email);
  if (!record) return false;
  if (Date.now() - record.lastAttempt > LOCKOUT_MS) {
    failedLogins.delete(email);
    return false;
  }
  return record.count >= MAX_FAILED;
}

function recordFailedLogin(email) {
  const record = failedLogins.get(email) || { count: 0, lastAttempt: 0 };
  record.count++;
  record.lastAttempt = Date.now();
  failedLogins.set(email, record);
}

function clearFailedLogins(email) {
  failedLogins.delete(email);
}

app.post('/api/auth/signup', authLimiter, async (req, res) => {
  try {
    const { email, password, name } = req.body;

    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Email and password are required' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    }
    if (password.length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters' });
    }
    if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      return res.status(400).json({ error: 'Password must include uppercase, lowercase, and a number' });
    }

    const existing = await findUserByEmail(email.toLowerCase().trim());
    if (existing) {
      return res.status(400).json({ error: 'Email already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 12);
    const id = crypto.randomUUID();
    const normalizedEmail = email.toLowerCase().trim();
    const user = await createUser({
      id,
      email: normalizedEmail,
      name: normalizedEmail.split('@')[0],
      password: hashedPassword,
    });

    // Generate TOTP secret for mandatory 2FA setup
    const secret = new OTPAuth.Secret({ size: 20 });
    const totp = new OTPAuth.TOTP({
      issuer: 'VaultTrace',
      label: normalizedEmail,
      secret,
      digits: 6,
      period: 30,
    });
    const uri = totp.toString();
    const qrDataUrl = await QRCode.toDataURL(uri);

    // Store pending state — session not granted until 2FA verified
    req.session.pending2FAUserId = user.id;
    req.session.pendingTotpSecret = secret.base32;

    res.json({ setup2FA: true, qrDataUrl, secret: secret.base32 });
  } catch (error) {
    console.error('Signup error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/signin', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password || typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Email and password are required' });
    }

    const normalizedEmail = email.toLowerCase().trim();

    if (checkLockout(normalizedEmail)) {
      return res.status(429).json({ error: 'Account temporarily locked. Try again in 15 minutes.' });
    }

    const user = await findUserByEmail(normalizedEmail);

    if (!user || !(await bcrypt.compare(password, user.password))) {
      recordFailedLogin(normalizedEmail);
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    clearFailedLogins(normalizedEmail);

    // If 2FA is enabled, require TOTP before granting session
    if (user.totp_secret) {
      const { totpCode } = req.body;
      if (!totpCode) {
        return res.json({ requires2FA: true });
      }
      const totp = new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromBase32(user.totp_secret), digits: 6, period: 30 });
      if (totp.validate({ token: totpCode, window: 1 }) === null) {
        return res.status(401).json({ error: 'Invalid authenticator code' });
      }
    }

    req.session.userId = user.id;
    res.json({ user: { id: user.id, email: user.email, createdAt: user.created_at } });
  } catch (error) {
    console.error('Signin error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/auth/me', async (req, res) => {
  if (!req.session.userId) {
    return res.json({ user: null });
  }
  const user = await findUserById(req.session.userId);
  if (!user) return res.json({ user: null });
  res.json({ user: { id: user.id, email: user.email, createdAt: user.created_at, has2FA: !!user.totp_secret } });
});

app.post('/api/auth/signout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

// ==================== 2FA (TOTP) ====================

// Verify TOTP code during signup — completes registration
app.post('/api/auth/2fa/verify', async (req, res) => {
  try {
    const { code } = req.body;
    const pendingSecret = req.session.pendingTotpSecret;
    const pendingUserId = req.session.pending2FAUserId;
    if (!pendingSecret || !pendingUserId) {
      return res.status(400).json({ error: 'No 2FA setup in progress' });
    }

    const totp = new OTPAuth.TOTP({
      secret: OTPAuth.Secret.fromBase32(pendingSecret),
      digits: 6,
      period: 30,
    });

    if (totp.validate({ token: code, window: 1 }) === null) {
      return res.status(400).json({ error: 'Invalid code. Try again.' });
    }

    // Save TOTP secret and grant session
    await setUserTotpSecret(pendingUserId, pendingSecret);
    req.session.userId = pendingUserId;
    delete req.session.pendingTotpSecret;
    delete req.session.pending2FAUserId;

    const user = await findUserById(pendingUserId);
    res.json({ user: { id: user.id, email: user.email, createdAt: user.created_at } });
  } catch (error) {
    console.error('2FA verify error:', error);
    res.status(500).json({ error: 'Failed to verify 2FA' });
  }
});

// ==================== CASE CRUD ====================

// POST /api/cases — Full case creation pipeline
app.post('/api/cases', requireAuth, async (req, res) => {
  try {
    const { title, rawInput, environment, whatITried, category, triageContext } = req.body;
    if (!rawInput || !rawInput.trim()) {
      return res.status(400).json({ error: 'Raw input is required' });
    }

    // 1. Redact secrets/PII
    const { sanitized, redactions, diffRanges } = redact(rawInput);

    // 2. Encrypt raw input
    const { ciphertext, nonce } = encryptRecord(rawInput);

    // 3. Compute signature for issue grouping
    const signature = computeSignature(sanitized);

    // 4. Detect language
    const language = extractLanguage(sanitized);

    // 5. Run deterministic triage
    const derived = triageIncident(sanitized);

    // 6. Compute embedding
    const compositeText = [title, sanitized].filter(Boolean).join(' ');
    const embedding = getEmbedding(compositeText);

    // 7. Find or create issue
    let issueId = null;
    if (signature) {
      const errorType = extractErrorType(sanitized);
      const issue = await findOrCreateIssue(signature, errorType, language, category || null);
      issueId = issue.id;
    }

    // 8. Create case
    const id = crypto.randomUUID();
    const caseRecord = await dbCreateCase({
      id,
      userId: req.session.userId,
      title: title || 'Untitled Case',
      sanitizedText: sanitized,
      rawCiphertext: ciphertext,
      rawNonce: nonce,
      redactionSummary: redactions,
      signature,
      issueId,
      language,
      category: category || null,
      severity: derived.severity,
      environment: environment || null,
      derived,
      embedding,
      triageContext: triageContext || null,
    });

    // 9. Save "what I tried" attempts
    if (whatITried && whatITried.trim()) {
      const attemptId = crypto.randomUUID();
      await dbCreateAttempt({
        id: attemptId,
        caseId: id,
        whatITried: whatITried.trim(),
        result: null,
      });
    }

    // 10. Return case (sanitized only, never raw)
    const { raw_ciphertext, raw_nonce, ...safeCase } = caseRecord;
    res.json({
      case: safeCase,
      triage: derived,
      redactionCount: redactions.length,
      diffRanges,
    });
  } catch (error) {
    console.error('Create case error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/cases — List with filters
app.get('/api/cases', requireAuth, async (req, res) => {
  try {
    const { language, category, severity, hasSecrets, search } = req.query;
    const cases = await dbGetCases(req.session.userId, { language, category, severity, hasSecrets, search });
    const safeCases = cases.map(({ raw_ciphertext, raw_nonce, ...safe }) => safe);
    res.json({ cases: safeCases });
  } catch (error) {
    console.error('Get cases error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/cases/:id — Get case (sanitized only)
app.get('/api/cases/:id', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });
    // Never return raw ciphertext in normal GET
    const { raw_ciphertext, raw_nonce, ...safeCase } = caseRecord;
    res.json({ case: safeCase });
  } catch (error) {
    console.error('Get case error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// PUT /api/cases/:id — Update case
app.put('/api/cases/:id', requireAuth, async (req, res) => {
  try {
    const { title, status, severity, language, category, environment } = req.body;
    const updates = {};
    if (title !== undefined) updates.title = title;
    if (status !== undefined) updates.status = status;
    if (severity !== undefined) updates.severity = severity;
    if (language !== undefined) updates.language = language;
    if (category !== undefined) updates.category = category;
    if (environment !== undefined) updates.environment = environment;

    const caseRecord = await dbUpdateCase(req.session.userId, req.params.id, updates);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });
    const { raw_ciphertext, raw_nonce, ...safeCase } = caseRecord;
    res.json({ case: safeCase });
  } catch (error) {
    console.error('Update case error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// DELETE /api/cases/:id
app.delete('/api/cases/:id', requireAuth, async (req, res) => {
  try {
    const deleted = await dbDeleteCase(req.session.userId, req.params.id);
    if (!deleted) return res.status(404).json({ error: 'Case not found' });
    res.json({ success: true });
  } catch (error) {
    console.error('Delete case error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// GET /api/cases/:id/raw — Decrypt and return raw text (explicit action)
app.get('/api/cases/:id/raw', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    if (!caseRecord.raw_ciphertext || !caseRecord.raw_nonce) {
      return res.status(404).json({ error: 'No encrypted raw data available' });
    }

    const rawText = decryptRecord(caseRecord.raw_ciphertext, caseRecord.raw_nonce);
    res.json({ raw: rawText });
  } catch (error) {
    console.error('Decrypt raw error:', error);
    res.status(500).json({ error: 'Failed to decrypt raw data' });
  }
});

// POST /api/cases/:id/triage — Run deterministic triage on sanitized_text
app.post('/api/cases/:id/triage', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });
    if (!caseRecord.sanitized_text) return res.status(400).json({ error: 'Case has no text to triage' });

    const derived = triageIncident(caseRecord.sanitized_text);
    await updateCaseDerived(req.session.userId, req.params.id, {
      derived,
      severity: derived.severity,
    });

    res.json({ triage: derived });
  } catch (error) {
    console.error('Triage error:', error);
    res.status(500).json({ error: 'Triage failed' });
  }
});

// POST /api/cases/:id/analyze — AI analysis (sends ONLY sanitized_text to Groq)
app.post('/api/cases/:id/analyze', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    // Check privacy toggle
    const aiEnabled = await getUserAIEnabled(req.session.userId);
    if (!aiEnabled) {
      return res.status(403).json({ error: 'AI analysis is disabled in your privacy settings' });
    }

    const derivedContext = caseRecord.derived
      ? `\nSeverity: ${caseRecord.derived.severity || caseRecord.severity}\nTimeline events: ${(caseRecord.derived.timeline || []).length}\nError clusters: ${(caseRecord.derived.clusters || []).length}`
      : '';

    const { apiKey, model } = await resolveAI(req.session.userId);
    const systemPrompt = `You are VaultTrace AI, a senior SRE and debugging specialist. Produce a thorough incident analysis. Be specific — reference actual log lines, timestamps, error messages, and service names from the input. Return JSON only with this exact structure:
{
  "summary": "3-5 sentence executive summary of what happened, when, and the blast radius",
  "rootCause": "Detailed root cause analysis. Reference specific log lines as evidence. Explain the chain of events that led to failure.",
  "impact": "What was affected — services, users, data. Quantify if possible from the logs.",
  "fix": {
    "immediate": ["Step-by-step actions to resolve right now, with actual commands or config changes where applicable"],
    "permanent": ["Longer-term fixes to prevent recurrence — be specific about what to change and why"]
  },
  "evidence": ["Direct quotes from the most important log lines that support the diagnosis"],
  "severity": "critical|high|medium|low with one-line justification",
  "tags": ["2-4 relevant tags like 'connection-pool', 'OOM', 'timeout']"
}`;

    // Build triage context string
    let triageCtx = '';
    if (caseRecord.triage_context_json) {
      try {
        const tc = typeof caseRecord.triage_context_json === 'string' ? JSON.parse(caseRecord.triage_context_json) : caseRecord.triage_context_json;
        const parts = [];
        if (tc.where) parts.push(`Environment: ${tc.where}`);
        if (tc.when) parts.push(`Onset: ${tc.when}`);
        if (tc.changed) parts.push(`Recent changes: ${tc.changed}`);
        if (tc.reproducible) parts.push(`Reproducibility: ${tc.reproducible}`);
        if (tc.impact) parts.push(`Impact: ${tc.impact}`);
        if (parts.length) triageCtx = '\nTriage Context: ' + parts.join(' | ');
      } catch {}
    }

    // Load project contexts
    let projectCtx = '';
    try {
      const contexts = await dbGetProjectContexts(req.session.userId);
      if (contexts.length > 0) {
        projectCtx = '\nProject Context:\n' + contexts.map(c => `[${c.label}] ${c.content}`).join('\n');
      }
    } catch {}

    // ONLY sends sanitized_text, never raw
    const response = await groqChat([
      { role: 'system', content: systemPrompt },
      { role: 'user', content: `Case: ${caseRecord.title || 'Untitled'}\nLanguage: ${caseRecord.language || 'unknown'}\nCategory: ${caseRecord.category || 'unknown'}${triageCtx}${projectCtx}\nSanitized logs:\n${(caseRecord.sanitized_text || '').substring(0, 4000)}${derivedContext}` }
    ], { model, temperature: 0.3, _apiKey: apiKey });

    const analysis = safeParseJson(response);
    if (!analysis) {
      return res.status(500).json({ error: 'Failed to parse AI analysis' });
    }

    await updateCaseAI(req.session.userId, req.params.id, {
      aiSummary: analysis.summary,
      aiNextSteps: analysis.nextSteps,
    });

    res.json({ analysis });
  } catch (error) {
    console.error('Analyze error:', error);
    res.status(500).json({ error: 'Analysis failed' });
  }
});

// POST /api/stream/analyze — SSE streaming AI analysis
app.post('/api/stream/analyze', requireAuth, async (req, res) => {
  try {
    const { caseId } = req.body;
    if (!caseId) return res.status(400).json({ error: 'caseId is required' });

    const caseRecord = await dbGetCaseById(req.session.userId, caseId);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    const aiEnabled = await getUserAIEnabled(req.session.userId);
    if (!aiEnabled) {
      return res.status(403).json({ error: 'AI analysis is disabled in your privacy settings' });
    }

    const derivedContext = caseRecord.derived
      ? `\nSeverity: ${caseRecord.derived.severity || caseRecord.severity}\nTimeline events: ${(caseRecord.derived.timeline || []).length}\nError clusters: ${(caseRecord.derived.clusters || []).length}`
      : '';

    const { apiKey, model } = await resolveAI(req.session.userId);
    const systemPrompt = `You are VaultTrace AI, a senior SRE and debugging specialist. Produce a thorough incident analysis. Be specific — reference actual log lines, timestamps, error messages, and service names from the input. Return JSON only with this exact structure:
{
  "summary": "3-5 sentence executive summary of what happened, when, and the blast radius",
  "rootCause": "Detailed root cause analysis. Reference specific log lines as evidence. Explain the chain of events that led to failure.",
  "impact": "What was affected — services, users, data. Quantify if possible from the logs.",
  "fix": {
    "immediate": ["Step-by-step actions to resolve right now, with actual commands or config changes where applicable"],
    "permanent": ["Longer-term fixes to prevent recurrence — be specific about what to change and why"]
  },
  "evidence": ["Direct quotes from the most important log lines that support the diagnosis"],
  "severity": "critical|high|medium|low with one-line justification",
  "tags": ["2-4 relevant tags like 'connection-pool', 'OOM', 'timeout']"
}`;

    // Build triage context for streaming endpoint
    let triageCtxStream = '';
    if (caseRecord.triage_context_json) {
      try {
        const tc = typeof caseRecord.triage_context_json === 'string' ? JSON.parse(caseRecord.triage_context_json) : caseRecord.triage_context_json;
        const parts = [];
        if (tc.where) parts.push(`Environment: ${tc.where}`);
        if (tc.when) parts.push(`Onset: ${tc.when}`);
        if (tc.changed) parts.push(`Recent changes: ${tc.changed}`);
        if (tc.reproducible) parts.push(`Reproducibility: ${tc.reproducible}`);
        if (tc.impact) parts.push(`Impact: ${tc.impact}`);
        if (parts.length) triageCtxStream = '\nTriage Context: ' + parts.join(' | ');
      } catch {}
    }

    // Load project contexts for streaming
    let projectCtxStream = '';
    try {
      const contexts = await dbGetProjectContexts(req.session.userId);
      if (contexts.length > 0) {
        projectCtxStream = '\nProject Context:\n' + contexts.map(c => `[${c.label}] ${c.content}`).join('\n');
      }
    } catch {}

    const sse = initSSE(res);
    let full = '';
    try {
      for await (const token of groqChatStream([
        { role: 'system', content: systemPrompt },
        { role: 'user', content: `Case: ${caseRecord.title || 'Untitled'}\nLanguage: ${caseRecord.language || 'unknown'}\nCategory: ${caseRecord.category || 'unknown'}${triageCtxStream}${projectCtxStream}\nSanitized logs:\n${(caseRecord.sanitized_text || '').substring(0, 4000)}${derivedContext}` }
      ], { temperature: 0.3, _apiKey: apiKey })) {
        full += token;
        sse.sendToken(token);
      }
    } catch (streamErr) {
      sse.error('Stream failed');
      return;
    }

    const analysis = safeParseJson(full);
    if (analysis) {
      await updateCaseAI(req.session.userId, caseId, {
        aiSummary: analysis.summary,
        aiNextSteps: analysis.nextSteps,
      });
      sse.sendJson({ parsed: analysis });
    }
    sse.done();
  } catch (error) {
    console.error('Stream analyze error:', error);
    if (!res.headersSent) res.status(500).json({ error: 'Analysis failed' });
  }
});

// GET /api/cases/:id/export — Export sanitized markdown report (never raw)
app.get('/api/cases/:id/export', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    const attempts = await dbGetAttempts(req.params.id);

    let md = `# ${caseRecord.title || 'Case'}\n\n`;
    md += `**Language:** ${caseRecord.language || 'N/A'} | **Category:** ${caseRecord.category || 'N/A'} | **Severity:** ${caseRecord.severity || 'N/A'}\n`;
    md += `**Status:** ${caseRecord.status || 'open'}\n\n`;

    if (caseRecord.redaction_summary_json) {
      try {
        const redactions = JSON.parse(caseRecord.redaction_summary_json);
        if (redactions.length > 0) {
          md += `> **Secrets Redacted:** ${redactions.length} sensitive items were automatically removed\n\n`;
        }
      } catch {}
    }

    md += `## Sanitized Content\n\`\`\`\n${caseRecord.sanitized_text || 'No content'}\n\`\`\`\n\n`;

    if (caseRecord.ai_summary) {
      md += `## AI Analysis\n${caseRecord.ai_summary}\n\n`;
    }

    if (caseRecord.ai_next_steps_json) {
      try {
        const steps = JSON.parse(caseRecord.ai_next_steps_json);
        if (steps.length > 0) {
          md += `## Next Steps\n${steps.map(s => `- ${s}`).join('\n')}\n\n`;
        }
      } catch {}
    }

    if (attempts.length > 0) {
      md += `## What I Tried\n`;
      for (const a of attempts) {
        md += `- **${a.what_i_tried}**${a.result ? ` → ${a.result}` : ''}\n`;
      }
      md += '\n';
    }

    md += `---\n*Exported from VaultTrace. Raw data is encrypted and not included in exports.*\n`;

    res.json({ markdown: md });
  } catch (error) {
    console.error('Export error:', error);
    res.status(500).json({ error: 'Export failed' });
  }
});

// GET /api/cases/:id/similar — Find similar cases via embedding
app.get('/api/cases/:id/similar', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    const allCases = await getCasesWithEmbeddings(req.session.userId);
    const compositeText = [caseRecord.title, caseRecord.sanitized_text].filter(Boolean).join(' ');
    const queryEmbedding = caseRecord.embedding || getEmbedding(compositeText);

    const results = allCases
      .filter(c => c.id !== caseRecord.id)
      .map(c => ({
        id: c.id,
        title: c.title,
        language: c.language,
        severity: c.severity,
        createdAt: c.created_at,
        similarity: cosineSimilarity(queryEmbedding, c.embedding)
      }))
      .filter(r => r.similarity > 0.1)
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, 10);

    res.json({ results });
  } catch (error) {
    console.error('Similar cases error:', error);
    res.status(500).json({ error: 'Similar search failed' });
  }
});

// ==================== ATTEMPTS ====================

app.post('/api/cases/:id/attempts', requireAuth, async (req, res) => {
  try {
    const { whatITried, result, expectedResult, logSnippet } = req.body;
    if (!whatITried || !whatITried.trim()) {
      return res.status(400).json({ error: 'whatITried is required' });
    }
    // Verify case belongs to user
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    const id = crypto.randomUUID();
    const attempt = await dbCreateAttempt({
      id,
      caseId: req.params.id,
      whatITried: whatITried.trim(),
      result: result || null,
      expectedResult: expectedResult || null,
      logSnippet: logSnippet || null,
    });
    res.json({ attempt });
  } catch (error) {
    console.error('Create attempt error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// POST /api/cases/:id/suggest-experiment — AI suggests next debugging step
app.post('/api/cases/:id/suggest-experiment', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    const attempts = await dbGetAttempts(req.params.id);
    if (attempts.length < 1) {
      return res.status(400).json({ error: 'Add at least one experiment first' });
    }

    const attemptsText = attempts.map((a, i) =>
      `Experiment ${i + 1}: ${a.what_i_tried}${a.expected_result ? ` (Expected: ${a.expected_result})` : ''}${a.result ? ` → Result: ${a.result}` : ' → No result yet'}${a.log_snippet ? `\n  Log: ${a.log_snippet}` : ''}`
    ).join('\n');

    const { apiKey, model } = await resolveAI(req.session.userId);
    const response = await groqChat([
      { role: 'system', content: 'You are VaultTrace AI, a debugging specialist. Based on the error context and previous experiments, suggest the single most useful next debugging experiment. Be specific and actionable. Return JSON only: {"suggestion": "what to try next", "rationale": "why this will help narrow down the root cause"}' },
      { role: 'user', content: `Error: ${caseRecord.title || 'Unknown'}\nSeverity: ${caseRecord.severity || 'unknown'}\nLogs (sanitized):\n${(caseRecord.sanitized_text || '').substring(0, 2000)}\n\nPrevious experiments:\n${attemptsText}` }
    ], { model, temperature: 0.4, _apiKey: apiKey });

    const suggestion = safeParseJson(response);
    res.json({ suggestion: suggestion || { suggestion: response, rationale: '' } });
  } catch (error) {
    console.error('Suggest experiment error:', error);
    res.status(500).json({ error: 'Suggestion failed' });
  }
});

app.get('/api/cases/:id/attempts', requireAuth, async (req, res) => {
  try {
    const caseRecord = await dbGetCaseById(req.session.userId, req.params.id);
    if (!caseRecord) return res.status(404).json({ error: 'Case not found' });

    const attempts = await dbGetAttempts(req.params.id);
    res.json({ attempts });
  } catch (error) {
    console.error('Get attempts error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ==================== ISSUES ====================

app.get('/api/issues', requireAuth, async (req, res) => {
  try {
    const issues = await dbGetIssues(req.session.userId);
    res.json({ issues });
  } catch (error) {
    console.error('Get issues error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/issues/:id', requireAuth, async (req, res) => {
  try {
    const issue = await dbGetIssueById(req.params.id);
    if (!issue) return res.status(404).json({ error: 'Issue not found' });

    const rawCases = await getCasesByIssueId(req.params.id);
    const cases = rawCases
      .filter(c => c.user_id === req.session.userId)
      .map(({ raw_ciphertext, raw_nonce, ...safe }) => safe);

    // Collect "what fixed it" from all linked cases' attempts that have a result
    const pastFixes = [];
    for (const c of cases) {
      const attempts = await dbGetAttempts(c.id);
      for (const a of attempts) {
        if (a.result && a.result.trim()) {
          pastFixes.push({
            caseId: c.id,
            caseTitle: c.title,
            whatITried: a.what_i_tried,
            result: a.result,
            date: a.created_at,
          });
        }
      }
    }

    res.json({ issue, cases, pastFixes });
  } catch (error) {
    console.error('Get issue error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ==================== SEARCH ====================

app.post('/api/search', requireAuth, async (req, res) => {
  try {
    const { query } = req.body;
    if (!query) return res.status(400).json({ error: 'Query is required' });

    const cases = await getCasesWithEmbeddings(req.session.userId);
    const queryEmbedding = getEmbedding(query);

    const results = cases
      .map(c => ({
        id: c.id,
        title: c.title,
        sanitizedText: (c.sanitized_text || '').substring(0, 200) + ((c.sanitized_text || '').length > 200 ? '...' : ''),
        language: c.language,
        severity: c.severity,
        createdAt: c.created_at,
        similarity: cosineSimilarity(queryEmbedding, c.embedding)
      }))
      .filter(r => r.similarity > 0.1)
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, 10);

    res.json({ results });
  } catch (error) {
    console.error('Search error:', error);
    res.status(500).json({ error: 'Search failed' });
  }
});

// ==================== INSIGHTS ====================

app.get('/api/insights/dashboard', requireAuth, async (req, res) => {
  try {
    const cases = await dbGetCases(req.session.userId);

    const languageCount = {};
    const severityCount = { critical: 0, high: 0, medium: 0, low: 0 };
    let secretsCaught = 0;

    for (const c of cases) {
      if (c.language) {
        languageCount[c.language] = (languageCount[c.language] || 0) + 1;
      }
      const sev = (c.severity || 'low').toLowerCase();
      if (severityCount[sev] !== undefined) severityCount[sev]++;

      if (c.redaction_summary_json) {
        try {
          const redactions = JSON.parse(c.redaction_summary_json);
          secretsCaught += redactions.length;
        } catch {}
      }
    }

    const topLanguages = Object.entries(languageCount)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([language, count]) => ({ language, count }));

    // top error clusters across triaged cases
    const clusterMap = new Map();
    for (const c of cases) {
      if (!c.derived?.clusters) continue;
      for (const cluster of c.derived.clusters) {
        const key = cluster.fingerprint;
        if (!clusterMap.has(key)) {
          clusterMap.set(key, { ...cluster, totalCount: 0, caseCount: 0 });
        }
        const entry = clusterMap.get(key);
        entry.totalCount += cluster.count;
        entry.caseCount++;
      }
    }
    const topClusters = Array.from(clusterMap.values())
      .sort((a, b) => b.totalCount - a.totalCount)
      .slice(0, 10);

    // top issues
    const issues = await dbGetIssues();
    const topIssues = issues.slice(0, 10);

    res.json({
      totalCases: cases.length,
      severityBreakdown: severityCount,
      topLanguages,
      topClusters,
      topIssues,
      secretsCaught,
    });
  } catch (error) {
    console.error('Dashboard insights error:', error);
    res.status(500).json({ error: 'Failed to load insights' });
  }
});

app.get('/api/insights/reliability', requireAuth, async (req, res) => {
  try {
    const cases = await dbGetCases(req.session.userId);

    const languageCount = {};
    const severityCount = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const c of cases) {
      if (c.language) {
        languageCount[c.language] = (languageCount[c.language] || 0) + 1;
      }
      const sev = (c.severity || 'low').toLowerCase();
      if (severityCount[sev] !== undefined) severityCount[sev]++;
    }

    const topLanguages = Object.entries(languageCount)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([language, count]) => ({ language, count }));

    const clusterMap = new Map();
    for (const c of cases) {
      if (!c.derived?.clusters) continue;
      for (const cluster of c.derived.clusters) {
        const key = cluster.fingerprint;
        if (!clusterMap.has(key)) {
          clusterMap.set(key, { ...cluster, totalCount: 0, caseCount: 0 });
        }
        const entry = clusterMap.get(key);
        entry.totalCount += cluster.count;
        entry.caseCount++;
      }
    }
    const topClusters = Array.from(clusterMap.values())
      .sort((a, b) => b.totalCount - a.totalCount)
      .slice(0, 10);

    res.json({
      totalCases: cases.length,
      severityBreakdown: severityCount,
      topLanguages,
      topClusters,
    });
  } catch (error) {
    console.error('Reliability insights error:', error);
    res.status(500).json({ error: 'Failed to load reliability insights' });
  }
});

app.post('/api/insights/patterns', requireAuth, async (req, res) => {
  try {
    const analyzed = await getAnalyzedCases(req.session.userId);

    if (analyzed.length < 2) {
      return res.json({
        patterns: {
          recurringFailures: ['Not enough cases yet. Triage more cases to detect failure patterns.'],
          recommendations: [],
          riskAreas: [],
          suggestion: 'Log and triage at least 3-5 cases to start seeing patterns.'
        }
      });
    }

    const context = analyzed.map(c =>
      `[${new Date(c.created_at).toLocaleDateString()}] ${c.language || 'unknown'} | severity: ${c.severity || 'unknown'} | ${c.ai_summary || (c.sanitized_text || '').substring(0, 200)}`
    ).join('\n');

    const { apiKey, model } = await resolveAI(req.session.userId);
    const systemPrompt = `You are a VaultTrace reliability analyst. Review case history to spot patterns in failures and debugging. Be specific and actionable. Return JSON only:
{
  "recurringFailures": ["specific recurring failure pattern 1", "pattern 2"],
  "recommendations": ["specific recommendation to improve reliability"],
  "riskAreas": ["language or area at risk"],
  "suggestion": "one specific action to take next"
}
Provide 2 to 3 items for each array.`;

    const response = await groqChat([
      { role: 'system', content: systemPrompt },
      { role: 'user', content: `All cases:\n${context}` }
    ], { model, temperature: 0.5, max_tokens: 1024, _apiKey: apiKey });

    const patterns = safeParseJson(response);
    if (!patterns) {
      return res.status(500).json({ error: 'Failed to parse failure patterns' });
    }

    res.json({ patterns });
  } catch (error) {
    console.error('Pattern analysis error:', error);
    res.status(500).json({ error: 'Pattern analysis failed' });
  }
});

// ==================== COACH (DEBUG ADVISOR) ====================

async function buildAdvisorContext(userId) {
  const cases = await dbGetCases(userId);
  const recent = cases.slice(0, 10);

  let context = '';
  if (recent.length > 0) {
    context += 'Recent cases:\n';
    context += recent.map(c =>
      `[${new Date(c.created_at).toLocaleDateString()}] ${c.language || 'unknown'} | severity: ${c.severity || 'unknown'} | ${(c.sanitized_text || '').substring(0, 200)}`
    ).join('\n');
  }
  return context;
}

async function buildAdvisorContextWithRAG(userId, lastUserMessage) {
  let context = await buildAdvisorContext(userId);

  if (lastUserMessage) {
    const cases = await getCasesWithEmbeddings(userId);
    const queryEmbedding = getEmbedding(lastUserMessage);
    const relevant = cases
      .map(c => ({ ...c, similarity: cosineSimilarity(queryEmbedding, c.embedding) }))
      .filter(r => r.similarity > 0.15)
      .sort((a, b) => b.similarity - a.similarity)
      .slice(0, 3);

    if (relevant.length > 0) {
      context += '\n\nRelevant past cases:\n';
      context += relevant.map(c =>
        `[${new Date(c.created_at).toLocaleDateString()}] ${c.language || 'unknown'}: ${(c.sanitized_text || '').substring(0, 200)}`
      ).join('\n');
    }
  }
  return context;
}

const ADVISOR_SYSTEM = (context) => `You are VaultTrace Advisor, an experienced debugging assistant with access to this user's case history.

${context}

Reference specific cases by date or language when relevant. Help with debugging, root cause analysis, code review, and best practices. Be direct, technical, and actionable. Keep responses 2 to 4 paragraphs.`;

app.post('/api/coach', requireAuth, async (req, res) => {
  try {
    const { messages } = req.body;
    if (!messages || !Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({ error: 'Messages array is required' });
    }

    const lastUserMsg = [...messages].reverse().find(m => m.role === 'user');
    const context = await buildAdvisorContextWithRAG(req.session.userId, lastUserMsg?.content);
    const trimmed = messages.slice(-20);

    const { apiKey, model } = await resolveAI(req.session.userId);
    const response = await groqChat([
      { role: 'system', content: ADVISOR_SYSTEM(context) },
      ...trimmed
    ], { model, temperature: 0.7, max_tokens: 1024, _apiKey: apiKey });

    res.json({ response });
  } catch (error) {
    console.error('Coach error:', error);
    res.status(500).json({ error: 'Advisor failed' });
  }
});

app.post('/api/stream/coach', requireAuth, async (req, res) => {
  try {
    const { messages } = req.body;
    if (!messages || !Array.isArray(messages) || messages.length === 0) {
      return res.status(400).json({ error: 'Messages array is required' });
    }

    const lastUserMsg = [...messages].reverse().find(m => m.role === 'user');
    const context = await buildAdvisorContextWithRAG(req.session.userId, lastUserMsg?.content);
    const trimmed = messages.slice(-20);

    const { apiKey, model } = await resolveAI(req.session.userId);
    const sse = initSSE(res);
    let full = '';
    try {
      for await (const token of groqChatStream([
        { role: 'system', content: ADVISOR_SYSTEM(context) },
        ...trimmed
      ], { temperature: 0.7, max_tokens: 1024, _apiKey: apiKey })) {
        full += token;
        sse.sendToken(token);
      }
    } catch (streamErr) {
      sse.error('Stream failed');
      return;
    }

    sse.sendJson({ response: full });
    sse.done();
  } catch (error) {
    console.error('Stream coach error:', error);
    if (!res.headersSent) res.status(500).json({ error: 'Advisor failed' });
  }
});

// ==================== PROJECT CONTEXTS ====================

app.get('/api/contexts', requireAuth, async (req, res) => {
  try {
    const contexts = await dbGetProjectContexts(req.session.userId);
    res.json({ contexts });
  } catch (error) {
    console.error('Get contexts error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/contexts', requireAuth, async (req, res) => {
  try {
    const { label, content } = req.body;
    if (!label || !content) return res.status(400).json({ error: 'Label and content are required' });
    const id = crypto.randomUUID();
    const context = await dbCreateProjectContext({ id, userId: req.session.userId, label, content });
    res.json({ context });
  } catch (error) {
    console.error('Create context error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/contexts/:id', requireAuth, async (req, res) => {
  try {
    const deleted = await dbDeleteProjectContext(req.session.userId, req.params.id);
    if (!deleted) return res.status(404).json({ error: 'Context not found' });
    res.json({ success: true });
  } catch (error) {
    console.error('Delete context error:', error);
    res.status(500).json({ error: 'Server error' });
  }
});

// ==================== SETTINGS ====================

app.post('/api/settings/api-key', requireAuth, async (req, res) => {
  try {
    const { apiKey } = req.body;
    if (!apiKey || !apiKey.trim()) {
      return res.status(400).json({ error: 'API key is required' });
    }

    const encrypted = encryptApiKey(apiKey.trim());
    await setUserApiKey(req.session.userId, encrypted);
    res.json({ success: true });
  } catch (error) {
    console.error('Save API key error:', error);
    res.status(500).json({ error: 'Failed to save API key' });
  }
});

app.get('/api/settings/has-key', requireAuth, async (req, res) => {
  const storedKey = await getUserApiKey(req.session.userId);
  const envKey = process.env.GROQ_API_KEY || '';
  res.json({ hasKey: !!(storedKey || envKey), premium: !!storedKey });
});

app.get('/api/settings/privacy', requireAuth, async (req, res) => {
  const aiEnabled = await getUserAIEnabled(req.session.userId);
  res.json({ aiEnabled });
});

app.put('/api/settings/privacy', requireAuth, async (req, res) => {
  try {
    const { aiEnabled } = req.body;
    await setUserAIEnabled(req.session.userId, aiEnabled !== false);
    res.json({ aiEnabled: aiEnabled !== false });
  } catch (error) {
    console.error('Privacy settings error:', error);
    res.status(500).json({ error: 'Failed to update privacy settings' });
  }
});

// ==================== REDACTION PREVIEW (client-side helper) ====================

app.post('/api/redact/preview', requireAuth, async (req, res) => {
  try {
    const { text } = req.body;
    if (!text) return res.json({ sanitized: '', redactions: [], diffRanges: [] });
    const result = redact(text);
    res.json(result);
  } catch (error) {
    console.error('Redaction preview error:', error);
    res.status(500).json({ error: 'Redaction preview failed' });
  }
});

// ==================== START ====================

if (process.env.NODE_ENV !== 'test') {
  initDB().then(() => {
    app.listen(PORT, () => {
      console.log(`VaultTrace running at http://localhost:${PORT}`);
    });
  }).catch(err => {
    console.error('Failed to initialize database:', err);
    process.exit(1);
  });
}

export default app;
