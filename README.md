# VaultTrace

**Privacy-first encrypted debug vault.** Paste logs, redact secrets, encrypt at rest, and get AI-powered triage.

VaultTrace is a full-stack web application that helps developers securely store, analyze, and triage debug logs. Raw input is automatically scanned for secrets and PII, encrypted before storage, and only sanitized data is ever sent to AI or exposed via the API.

## Features

- **Secret & PII Redaction** — 12 detector patterns (AWS keys, OpenAI/Stripe/Groq keys, JWTs, Bearer tokens, private keys, emails, phones, IPs, env values) automatically scan and redact sensitive data before storage
- **Encryption at Rest** — Raw logs are encrypted with AES-256-GCM using a per-record random nonce and stored as BYTEA; only explicit user action can decrypt
- **AI Triage** — Groq-powered analysis provides root cause summaries, next steps, and severity assessment using *only* sanitized text
- **Stack Trace Parsing** — JavaScript, Python, and Java stack traces are parsed and normalized to compute structural signatures
- **Issue Grouping** — Cases with the same error type and call stack (regardless of line numbers) are automatically grouped into issues
- **Deterministic Triage** — Timeline extraction, error clustering, and severity scoring work without any AI calls
- **Similar Case Search** — Embedding-based cosine similarity finds related past cases
- **Debug Advisor** — AI chat assistant for debugging guidance, best practices, and stack trace analysis
- **Export** — Download sanitized markdown reports that never contain raw secrets

## Architecture

```
Browser (Vanilla JS SPA)
  │
  ├── Redaction preview (debounced, calls /api/redact/preview)
  ├── Case form → POST /api/cases
  └── SSE streaming ← /api/stream/analyze
  │
Express Server
  │
  ├── redact.js     → 12-pattern secret/PII scanner
  ├── vault.js      → AES-256-GCM per-record encryption
  ├── signature.js  → Stack trace parsing + signature hashing
  ├── triage.js     → Timeline extraction + error clustering
  │
  └── Groq AI (only receives sanitized text)
  │
PostgreSQL
  ├── cases (sanitized_text + raw_ciphertext BYTEA + raw_nonce BYTEA)
  ├── issues (grouped by stack trace signature)
  ├── attempts ("what I tried" per case)
  ├── tags
  └── users (with encrypted API keys)
```

### Case Creation Pipeline

1. `redact(rawInput)` — scan and redact secrets/PII
2. `vault.encryptRecord(rawInput)` — AES-256-GCM encrypt raw text
3. `signature.computeSignature(sanitized)` — compute structural hash
4. `signature.extractLanguage(sanitized)` — detect language
5. `triage.triageIncident(sanitized)` — extract timeline + clusters + severity
6. `getEmbedding(sanitized + title)` — generate embedding for similarity search
7. `findOrCreateIssue(signature)` — group into issue
8. INSERT into cases with all computed fields

## Tech

| | |
|---|---|
| Backend | Express.js |
| Frontend | Vanilla JS, no build step |
| AI | Groq API (free tier built in, optional upgrade with your own key) |
| Database | PostgreSQL |
| Encryption | AES-256-GCM with scrypt key derivation |
| Redaction | 12-pattern regex engine (secrets, PII, keys, tokens) |
| Triage | Deterministic log parsing (regex timestamps, SHA-256 clustering) |
| Signatures | Stack trace normalization + SHA-256 hashing |
| Auth | bcryptjs + express-session (Postgres backed) |
| Search | Character trigram vectors (384 dim) + cosine similarity |
| Tests | Vitest + Supertest |
| CI | GitHub Actions (Node 18/20/22 + Postgres) |
| Deploy | Render / Docker / Oracle Cloud |

## Setup

```bash
git clone https://github.com/BenHilderman/ClearMindAI.git
cd ClearMindAI
npm install

# start a local postgres and set the connection string
export DATABASE_URL=postgres://user:pass@localhost:5432/vaulttrace

# optional: 64-char hex key for vault encryption (falls back to SESSION_SECRET + scrypt)
export VAULT_MASTER_KEY=

# required: powers the free tier AI for all users
export GROQ_API_KEY=gsk_your_key_here

npm start
# http://localhost:3000
```

Or with Docker:

```bash
GROQ_API_KEY=gsk_your_key_here docker compose up
# http://localhost:3000
```

## Environment Variables

| Variable | Required | Description |
|----------|----------|-------------|
| `DATABASE_URL` | Yes | PostgreSQL connection string |
| `SESSION_SECRET` | Yes (prod) | Session signing secret |
| `GROQ_API_KEY` | Yes | Groq API key for AI features |
| `VAULT_MASTER_KEY` | No | 64-char hex key for vault encryption. Falls back to `SESSION_SECRET` + scrypt |
| `DATABASE_SSL` | No | Set to `true` for SSL database connections |

## Tests

```bash
# requires a running Postgres (set DATABASE_URL)
npm test
npm run test:watch
```

## API

```
POST /api/cases                  create case (title, rawInput, environment, whatITried)
GET  /api/cases                  list cases (?language=&category=&severity=&hasSecrets=&search=)
GET  /api/cases/:id              get case (sanitized text only)
PUT  /api/cases/:id              update case
DELETE /api/cases/:id            delete case
GET  /api/cases/:id/raw          decrypt and return raw text (explicit action)

POST /api/cases/:id/triage       run deterministic triage (timeline + clusters + severity)
POST /api/cases/:id/analyze      AI analysis (sends only sanitized text)
GET  /api/cases/:id/similar      find similar cases via embedding search
GET  /api/cases/:id/export       export sanitized markdown report

POST /api/cases/:id/attempts     add "what I tried" attempt
GET  /api/cases/:id/attempts     list attempts for case

GET  /api/issues                 list issues (grouped by stack trace signature)
GET  /api/issues/:id             issue detail with linked cases

GET  /api/insights/dashboard     stats: total cases, secrets caught, top issues
GET  /api/settings/privacy       get AI enabled setting
PUT  /api/settings/privacy       toggle AI on/off per user

POST /api/redact/preview         preview redaction (returns sanitized + redactions)

POST /api/stream/analyze         streaming AI analysis (SSE)
POST /api/stream/coach           streaming debug advisor (SSE)
POST /api/coach                  debug advisor chat
```

## Project Structure

```
server.js              routes, auth, AI calls, case creation pipeline
db.js                  PostgreSQL access layer (cases, issues, attempts, tags)
redact.js              12-pattern secret/PII redaction engine
vault.js               AES-256-GCM per-record encryption
signature.js           stack trace parsing + signature hashing
triage.js              deterministic log parsing engine
public/
  index.html           SPA shell (dark vault theme)
  app.js               frontend logic (redaction preview, case management, issues)
  styles.css           dark vault theme
tests/
  server.test.js       integration tests (cases, issues, redaction, export)
  triage.test.js       unit tests for log parsing
  redact.test.js       unit tests for all 12 redaction detectors
  vault.test.js        encryption roundtrip tests
  signature.test.js    stack trace parsing + signature tests
Dockerfile             node:20-slim container
docker-compose.yml     app + postgres:16
render.yaml            Render deployment blueprint
.github/workflows/
  ci.yml               CI pipeline
  deploy.yml           auto-deploy on push to main
```

## Threat Model

### What VaultTrace Protects Against

| Threat | Mitigation |
|--------|------------|
| **Secrets leaking to AI** | Raw text is never sent to Groq. Only `sanitized_text` (post-redaction) is used in AI prompts. |
| **Secrets in database** | Raw logs are AES-256-GCM encrypted (`raw_ciphertext` + `raw_nonce` BYTEA columns). Sanitized text stored separately. |
| **Secrets in API responses** | `GET /api/cases/:id` returns only sanitized text. Raw decryption requires explicit `GET /api/cases/:id/raw`. |
| **Secrets in exports** | Markdown export uses only `sanitized_text`. |
| **User API key exposure** | User-provided Groq API keys are encrypted at rest with the vault key. |
| **Database breach** | Without `VAULT_MASTER_KEY` (or `SESSION_SECRET`), encrypted columns are unreadable. |

### What VaultTrace Does NOT Protect Against

| Limitation | Notes |
|------------|-------|
| **Server memory** | Raw text exists in plaintext in server memory during the request lifecycle. |
| **Redaction completeness** | The 12 detectors cover common patterns but cannot guarantee 100% secret detection. Unknown formats may pass through. |
| **Key management** | `VAULT_MASTER_KEY` is a symmetric key stored as an environment variable. A compromised server with access to this variable can decrypt all records. |
| **Client-side security** | The browser handles raw input before submission. A compromised browser can capture input before encryption. |
| **Network interception** | HTTPS is assumed but not enforced by the application. Deploy behind TLS termination. |

## License

MIT
