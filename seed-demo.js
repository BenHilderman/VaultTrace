/**
 * VaultTrace Demo Data Seeder
 * Run: node seed-demo.js
 *
 * Creates a demo user + 8 cases spanning different languages, severities,
 * categories, and stack traces. Two pairs share signatures to test issue grouping.
 * Includes fake secrets to test redaction, attempts to test "What I Tried", etc.
 */

const BASE = 'http://localhost:3000';

async function api(method, path, body) {
  const opts = { method, headers: { 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  // carry cookies
  if (api._cookie) opts.headers['Cookie'] = api._cookie;
  const res = await fetch(`${BASE}${path}`, opts);
  // capture set-cookie
  const sc = res.headers.get('set-cookie');
  if (sc) api._cookie = sc.split(';')[0];
  return res.json();
}
api._cookie = '';

// ─── DEMO CASES ───────────────────────────────────────────────

const cases = [

  // ── 1. OOM Crash (Java, critical) ──────────────────────────
  {
    title: 'OOM crash during v2.3.1 deploy',
    category: 'memory',
    environment: { os: 'Kubernetes / JVM 17', version: 'v2.3.1', repo: 'payment-api/main' },
    triageContext: { where: 'production', when: 'just now', reproducible: 'always', impact: 'total outage', changed: 'Deployed v2.3.1 with new cart serializer' },
    rawInput: `2024-01-15T14:30:00.000Z INFO [deployer] Starting rolling deploy payment-api v2.3.1
2024-01-15T14:30:02.000Z INFO [k8s] Pod payment-api-7b9f4 starting with image payment-api:v2.3.1
2024-01-15T14:30:05.000Z INFO [k8s] Pod payment-api-7b9f4 ready, passing health checks
2024-01-15T14:30:08.000Z INFO [deployer] Shifting 25% traffic to v2.3.1 pods
2024-01-15T14:30:15.000Z INFO [payment-api-7b9f4] Processing checkout request req_abc123
2024-01-15T14:30:15.000Z DEBUG [payment-api-7b9f4] Auth token: Bearer eyJhbGciOiJIUzI1NiJ9.dGVzdA.abc123secret
2024-01-15T14:30:30.000Z WARN [k8s] Pod payment-api-7b9f4 memory usage at 78% (624Mi/800Mi)
2024-01-15T14:30:45.000Z WARN [k8s] Pod payment-api-7b9f4 memory usage at 85% (680Mi/800Mi)
2024-01-15T14:31:00.000Z WARN [k8s] Pod payment-api-7b9f4 memory usage at 92% (736Mi/800Mi)
2024-01-15T14:31:05.000Z ERROR [k8s] Pod payment-api-7b9f4 OOMKilled (exit code 137)
2024-01-15T14:31:05.000Z ERROR [payment-api-7b9f4] java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)
  at com.payment.api.Router.handle(Router.java:234)
2024-01-15T14:31:06.000Z INFO [k8s] Restarting pod payment-api-7b9f4
2024-01-15T14:31:10.000Z WARN [lb] Upstream payment-api-7b9f4 unhealthy, rerouting
2024-01-15T14:31:45.000Z ERROR [k8s] Pod payment-api-3c2d1 OOMKilled (exit code 137)
2024-01-15T14:31:45.000Z ERROR [payment-api-3c2d1] java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)
  at com.payment.api.Router.handle(Router.java:234)
2024-01-15T14:31:50.000Z ERROR [lb] No healthy upstreams for payment-api
2024-01-15T14:31:50.000Z ERROR [gateway] 502 Bad Gateway for /api/v2/checkout
2024-01-15T14:32:00.000Z WARN [alertmanager] FIRING: PaymentAPIDown severity=critical
2024-01-15T14:36:00.000Z INFO [deployer] Rollback payment-api v2.3.1 -> v2.3.0
2024-01-15T14:39:00.000Z INFO [alertmanager] RESOLVED: PaymentAPIDown`,
    attempts: [
      { whatITried: 'Rolled back to v2.3.0', result: 'Service recovered immediately after rollback' },
      { whatITried: 'Checked heap dump from CartSerializer', expectedResult: 'Normal object graph', result: 'Found unbounded ArrayList growing with nested cart items — no size limit on serialization depth' },
    ],
  },

  // ── 2. Same OOM signature, different day (tests issue grouping) ──
  {
    title: 'OOM crash after re-deploying v2.3.1 with fix attempt',
    category: 'memory',
    environment: { os: 'Kubernetes / JVM 17', version: 'v2.3.1-fix1', repo: 'payment-api/fix/cart-depth' },
    triageContext: { where: 'staging', when: 'today', reproducible: 'always', impact: 'degraded', changed: 'Added depth limit to CartSerializer, redeployed' },
    rawInput: `2024-01-17T09:10:00.000Z INFO [deployer] Deploy payment-api v2.3.1-fix1 to staging
2024-01-17T09:10:05.000Z INFO [k8s] Pod payment-api-staging-a1b2 ready
2024-01-17T09:10:30.000Z INFO [payment-api-staging-a1b2] Processing load test: 500 concurrent checkouts
2024-01-17T09:11:00.000Z WARN [k8s] Pod payment-api-staging-a1b2 memory 82% (656Mi/800Mi)
2024-01-17T09:11:15.000Z ERROR [k8s] Pod payment-api-staging-a1b2 OOMKilled (exit code 137)
2024-01-17T09:11:15.000Z ERROR [payment-api-staging-a1b2] java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)
  at com.payment.api.Router.handle(Router.java:234)
2024-01-17T09:11:20.000Z INFO [k8s] Restarting pod
2024-01-17T09:12:00.000Z INFO [deployer] Staging deploy failed, blocking prod promotion`,
    attempts: [
      { whatITried: 'Increased memory limit to 1200Mi', expectedResult: 'No OOM under load', result: 'Survived 500 concurrent, but still leaks slowly — OOM after ~20 min' },
      { whatITried: 'Added -XX:+UseG1GC and -XX:MaxGCPauseMillis=200', result: 'GC pauses reduced but leak persists' },
      { whatITried: 'Used async streaming serializer instead of in-memory ArrayList', result: 'Fixed! Memory stays flat at 320Mi under full load' },
    ],
  },

  // ── 3. Python ConnectionError (network, high) ─────────────
  {
    title: 'Redis connection pool exhaustion in worker queue',
    category: 'network',
    environment: { os: 'Ubuntu 22.04 / Python 3.11', version: 'v4.8.0', repo: 'task-worker/main' },
    triageContext: { where: 'production', when: 'this week', reproducible: 'sometimes', impact: 'degraded', changed: 'Increased worker concurrency from 8 to 32' },
    rawInput: `2024-02-03T08:15:00Z INFO worker.main Starting task-worker v4.8.0 with 32 workers
2024-02-03T08:15:01Z INFO worker.redis Connected to redis://prod-redis.internal:6379 pool_size=10
2024-02-03T08:15:02Z INFO worker.queue Consuming from queue: email-notifications
2024-02-03T08:22:14Z WARN worker.redis Connection pool at capacity (10/10), 22 waiters
2024-02-03T08:22:15Z WARN worker.redis Connection pool at capacity (10/10), 28 waiters
2024-02-03T08:22:30Z ERROR worker.task Task email_send_batch_4491 failed
Traceback (most recent call last):
  File "/app/worker/executor.py", line 89, in execute_task
    result = await task.run(context)
  File "/app/worker/tasks/email.py", line 45, in run
    template = await self.redis.get(f"template:{self.template_id}")
  File "/app/lib/redis_client.py", line 112, in get
    conn = await self.pool.acquire(timeout=5.0)
redis.exceptions.ConnectionError: Timeout waiting for connection from pool (5.0s)
2024-02-03T08:22:31Z ERROR worker.task Task email_send_batch_4492 failed
Traceback (most recent call last):
  File "/app/worker/executor.py", line 89, in execute_task
    result = await task.run(context)
  File "/app/worker/tasks/email.py", line 45, in run
    template = await self.redis.get(f"template:{self.template_id}")
  File "/app/lib/redis_client.py", line 112, in get
    conn = await self.pool.acquire(timeout=5.0)
redis.exceptions.ConnectionError: Timeout waiting for connection from pool (5.0s)
2024-02-03T08:22:45Z WARN worker.health 14 tasks failed in last 60s, circuit breaker OPEN
2024-02-03T08:23:00Z INFO worker.health Circuit breaker half-open, retrying...
2024-02-03T08:23:02Z INFO worker.task Task email_send_batch_4495 succeeded (retry)
2024-02-03T08:23:10Z INFO worker.health Circuit breaker CLOSED, resuming normal operation
DATABASE_URL=postgres://admin:s3cret_p@ssw0rd@db.internal:5432/production
REDIS_PASSWORD=r3d1s_sup3r_s3cr3t`,
    attempts: [
      { whatITried: 'Increased Redis pool size to 50', expectedResult: 'No more pool exhaustion', result: 'Reduced frequency but still happens under burst load' },
    ],
  },

  // ── 4. JavaScript TypeError (crash, medium) ───────────────
  {
    title: 'TypeError: Cannot read properties of undefined in dashboard',
    category: 'crash',
    environment: { os: 'Node 20 / React 18', version: 'v3.2.0', repo: 'web-dashboard/feature/charts' },
    triageContext: { where: 'staging', when: 'today', reproducible: 'always', impact: 'minor', changed: 'Refactored chart data fetching to use React Query' },
    rawInput: `[2024-02-10 11:04:22.331] ERROR Uncaught TypeError: Cannot read properties of undefined (reading 'map')
    at DashboardChart (webpack:///src/components/DashboardChart.tsx:47:28)
    at renderWithHooks (webpack:///node_modules/react-dom/cjs/react-dom.development.js:14985:18)
    at mountIndeterminateComponent (webpack:///node_modules/react-dom/cjs/react-dom.development.js:17811:13)
    at beginWork (webpack:///node_modules/react-dom/cjs/react-dom.development.js:19049:16)
    at HTMLUnknownElement.callCallback (webpack:///node_modules/react-dom/cjs/react-dom.development.js:3945:14)
[2024-02-10 11:04:22.335] WARN React error boundary caught above error, rendering fallback
[2024-02-10 11:04:22.340] INFO User session: user_id=usr_8a2f3b, page=/dashboard
[2024-02-10 11:04:22.341] DEBUG API response for /api/metrics was { data: null, status: 204 }
[2024-02-10 11:04:22.342] INFO Expected response shape: { data: { series: [...] } }
API_KEY=sk-proj-abc123def456ghi789jkl012
NEXT_PUBLIC_STRIPE_KEY=pk_live_51234ABCDxyz`,
    attempts: [
      { whatITried: 'Added optional chaining: data?.series?.map()', expectedResult: 'No crash on null data', result: 'Fixed the crash but chart shows blank — need proper empty state' },
      { whatITried: 'Added loading/empty state to DashboardChart component', result: 'Shows "No data available" message when API returns 204' },
    ],
  },

  // ── 5. Go Panic (crash, critical) ─────────────────────────
  {
    title: 'Goroutine panic: nil pointer in auth middleware',
    category: 'crash',
    environment: { os: 'Alpine 3.18 / Go 1.21', version: 'v1.9.3', repo: 'api-gateway/main' },
    triageContext: { where: 'production', when: 'just now', reproducible: 'sometimes', impact: 'total outage', changed: 'Upgraded jwt-go to v5 for security patch' },
    rawInput: `2024-02-12T16:00:01Z INFO api-gateway starting on :8080 version=v1.9.3
2024-02-12T16:00:02Z INFO middleware chain: [ratelimit, auth, cors, logging]
2024-02-12T16:05:33Z ERROR goroutine 847 [running]:
runtime/debug.Stack()
	/usr/local/go/src/runtime/debug/stack.go:24 +0x5e
runtime/debug.PrintStack()
	/usr/local/go/src/runtime/debug/stack.go:16 +0x1a
main.recoverMiddleware.func1.1()
	/app/middleware/recover.go:18 +0x6f
panic(0x1a2b3c4, 0xc0004a2018)
	/usr/local/go/src/runtime/panic.go:884 +0x212
github.com/myorg/api-gateway/middleware.AuthMiddleware.func1(0xc0004a2000)
	/app/middleware/auth.go:67 +0x1a5
goroutine 847 created by net/http.(*Server).Serve
	/usr/local/go/src/net/http/server.go:3086 +0x5e

panic: runtime error: invalid memory address or nil pointer dereference
[signal SIGSEGV: segmentation violation code=0x1 addr=0x20 pc=0x8a3b45]

goroutine 847 [running]:
github.com/myorg/api-gateway/middleware.AuthMiddleware.func1(0xc0004a2000)
	/app/middleware/auth.go:67 +0x1a5
2024-02-12T16:05:33Z FATAL server crashed, restarting in 5s
2024-02-12T16:05:38Z INFO api-gateway restarted on :8080
2024-02-12T16:06:12Z ERROR goroutine 912 [running]:
panic: runtime error: invalid memory address or nil pointer dereference
github.com/myorg/api-gateway/middleware.AuthMiddleware.func1(0xc0004b1000)
	/app/middleware/auth.go:67 +0x1a5
2024-02-12T16:06:12Z FATAL server crashed again
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE`,
    attempts: [
      { whatITried: 'Checked auth.go:67 — jwt.Parse() returns (nil, err) in v5 but old code only checked err', expectedResult: 'Token object should be non-nil', result: 'Confirmed: jwt-go v5 changed return behavior. v4 returned (token, nil) on success, v5 can return (nil, nil) for empty auth header' },
    ],
  },

  // ── 6. Same Go panic signature (tests issue grouping) ─────
  {
    title: 'Auth middleware nil panic — resumed after hotfix',
    category: 'crash',
    environment: { os: 'Alpine 3.18 / Go 1.21', version: 'v1.9.4-hotfix', repo: 'api-gateway/hotfix/jwt-nil' },
    triageContext: { where: 'production', when: 'today', reproducible: 'once', impact: 'minor', changed: 'Applied nil check hotfix for jwt token' },
    rawInput: `2024-02-12T17:30:00Z INFO api-gateway starting on :8080 version=v1.9.4-hotfix
2024-02-12T17:30:01Z INFO middleware chain: [ratelimit, auth, cors, logging]
2024-02-12T17:30:02Z INFO hotfix applied: nil-safe JWT token handling in auth.go
2024-02-12T17:45:00Z INFO healthy: 2000 requests/min, 0 errors, p99=12ms
2024-02-12T18:15:22Z ERROR goroutine 3341 [running]:
panic: runtime error: invalid memory address or nil pointer dereference
github.com/myorg/api-gateway/middleware.AuthMiddleware.func1(0xc0005c2000)
	/app/middleware/auth.go:67 +0x1a5
2024-02-12T18:15:22Z WARN recovered from panic, request dropped
2024-02-12T18:15:23Z INFO server still running, single request failed
2024-02-12T18:20:00Z INFO healthy: 1998 requests/min, 1 error, p99=11ms`,
    attempts: [
      { whatITried: 'Traced the specific request — had malformed base64 in Authorization header', result: 'jwt.Parse v5 returns (nil, nil) for unparseable tokens. Added explicit nil guard + 401 response' },
      { whatITried: 'Added fuzz test for Authorization header edge cases', expectedResult: 'All malformed inputs handled gracefully', result: 'Found 3 more edge cases: empty bearer, whitespace-only, truncated base64. All now return 401.' },
    ],
  },

  // ── 7. Database slow query (performance, medium) ──────────
  {
    title: 'Slow dashboard load — N+1 query on user profiles',
    category: 'performance',
    environment: { os: 'Postgres 15 / Node 20', version: 'v5.1.0', repo: 'admin-panel/main' },
    triageContext: { where: 'production', when: 'this week', reproducible: 'always', impact: 'degraded', changed: 'Added team members list to dashboard sidebar' },
    rawInput: `2024-02-08T10:00:00Z INFO [admin-panel] GET /api/dashboard 200 4823ms
2024-02-08T10:00:00Z WARN [db] Slow query detected (4.2s total for request)
2024-02-08T10:00:00Z DEBUG [db] Query 1/1: SELECT * FROM teams WHERE org_id = $1  — 12ms
2024-02-08T10:00:00Z DEBUG [db] Query 2/48: SELECT * FROM users WHERE id = $1  — 8ms
2024-02-08T10:00:00Z DEBUG [db] Query 3/48: SELECT * FROM users WHERE id = $1  — 9ms
2024-02-08T10:00:00Z DEBUG [db] Query 4/48: SELECT * FROM users WHERE id = $1  — 7ms
2024-02-08T10:00:00Z DEBUG [db] ... (44 more individual user queries)
2024-02-08T10:00:00Z DEBUG [db] Query 48/48: SELECT * FROM users WHERE id = $1  — 11ms
2024-02-08T10:00:00Z WARN [db] N+1 detected: 48 queries for "users" table in single request
2024-02-08T10:00:00Z INFO [db] Suggestion: Use SELECT * FROM users WHERE id = ANY($1) with array
2024-02-08T10:00:01Z INFO [metrics] p95 dashboard load: 4.8s (SLO target: 500ms)
2024-02-08T10:00:01Z WARN [metrics] SLO violation: dashboard p95 is 9.6x above target
2024-02-08T10:05:00Z INFO [admin-panel] GET /api/dashboard 200 5102ms
2024-02-08T10:05:00Z WARN [db] Slow query detected (4.9s total for request)
2024-02-08T10:05:00Z WARN [db] N+1 detected: 52 queries for "users" table in single request`,
    attempts: [
      { whatITried: 'Replaced N+1 with single IN query: SELECT * FROM users WHERE id = ANY($1::uuid[])', expectedResult: 'Dashboard loads under 500ms', result: 'Dashboard now loads in 180ms. Single query takes 15ms for 50 users.' },
    ],
  },

  // ── 8. Docker / CI deploy failure (deploy, high) ──────────
  {
    title: 'CI pipeline fails — Docker build OOM on GitHub Actions',
    category: 'deploy',
    environment: { os: 'GitHub Actions / Docker 24', version: 'v2.0.0', repo: 'monorepo/main' },
    triageContext: { where: 'ci', when: 'today', reproducible: 'always', impact: 'degraded', changed: 'Added Rust workspace to monorepo, Dockerfile now builds 3 services' },
    rawInput: `2024-02-11T14:00:00Z [CI] Starting build job: build-and-push
2024-02-11T14:00:01Z [CI] Runner: ubuntu-latest (7GB RAM, 2 CPU)
2024-02-11T14:00:02Z [docker] Building Dockerfile with --target=production
2024-02-11T14:00:02Z [docker] Step 1/14: FROM rust:1.75-bookworm AS rust-builder
2024-02-11T14:02:30Z [docker] Step 5/14: RUN cargo build --release --workspace
2024-02-11T14:02:30Z [cargo] Compiling 342 crates...
2024-02-11T14:08:45Z [cargo] Compiling service-a v0.1.0
2024-02-11T14:12:20Z [cargo] Compiling service-b v0.1.0
2024-02-11T14:15:00Z [docker] Step 5/14 memory usage: 6.2GB / 7.0GB
2024-02-11T14:16:30Z [cargo] error: could not compile \`service-c\`
2024-02-11T14:16:30Z [cargo] Caused by: process didn't exit successfully (signal: 9, SIGKILL)
2024-02-11T14:16:31Z [docker] ERROR: process "/bin/sh -c cargo build --release --workspace" did not complete successfully: exit code: 137
2024-02-11T14:16:31Z [docker] ERROR: executor failed running: exit code 137
2024-02-11T14:16:32Z [CI] Build failed with exit code 137 (OOM killed)
2024-02-11T14:16:32Z [CI] Job duration: 16m 30s
DOCKER_PASSWORD=dckr_pat_aBcDeFgHiJkLmNoPqRsT
GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuvwxyz`,
    attempts: [
      { whatITried: 'Split Dockerfile into 3 separate builds with --target flags', expectedResult: 'Each build fits in 7GB', result: 'Each service builds separately in ~4GB. CI passes. Total build time similar due to parallelism.' },
    ],
  },
];

// ─── MAIN ──────────────────────────────────────────────────────

async function seed() {
  console.log('Seeding VaultTrace demo data...\n');

  // 1. Create demo user
  console.log('1. Creating demo user...');
  let user = await api('POST', '/api/auth/signup', {
    email: 'demo@vaulttrace.dev',
    password: 'demo1234',
    name: 'Demo Engineer',
  });
  if (user.error && user.error.includes('exists')) {
    console.log('   User exists, signing in...');
    user = await api('POST', '/api/auth/signin', {
      email: 'demo@vaulttrace.dev',
      password: 'demo1234',
    });
  }
  if (user.error) { console.error('   Auth failed:', user.error); return; }
  console.log('   Logged in as:', user.user.name);

  // 2. Add project contexts
  console.log('\n2. Adding project contexts...');
  await api('POST', '/api/contexts', {
    label: 'Infrastructure',
    content: 'We run on Kubernetes (EKS) with 3 node groups. Services: payment-api (Java 17), task-worker (Python 3.11), api-gateway (Go 1.21), web-dashboard (React 18 + Node 20), admin-panel (Node 20). Database: Postgres 15 on RDS. Cache: Redis 7 ElastiCache. CI: GitHub Actions.',
  });
  await api('POST', '/api/contexts', {
    label: 'Deploy Process',
    content: 'Rolling deploys via ArgoCD. Canary at 25% -> 50% -> 100% with 5-min bake time between stages. Automatic rollback on 5xx rate > 1%. Staging mirrors prod topology. Feature flags via LaunchDarkly.',
  });
  console.log('   Added 2 project contexts');

  // 3. Create cases
  console.log('\n3. Creating cases...');
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    console.log(`   [${i + 1}/${cases.length}] ${c.title}`);

    const res = await api('POST', '/api/cases', {
      title: c.title,
      rawInput: c.rawInput,
      category: c.category,
      environment: c.environment,
      triageContext: c.triageContext,
    });

    if (res.error) {
      console.error('     FAILED:', res.error);
      continue;
    }

    const caseId = res.case.id;
    console.log(`     -> id=${caseId}, severity=${res.case.severity}, lang=${res.case.language}`);

    // Add attempts
    if (c.attempts) {
      for (const att of c.attempts) {
        await api('POST', `/api/cases/${caseId}/attempts`, att);
      }
      console.log(`     -> ${c.attempts.length} attempt(s) added`);
    }

    // Small delay to avoid hammering
    await new Promise(r => setTimeout(r, 200));
  }

  // 4. Summary
  console.log('\n4. Verifying...');
  const casesRes = await api('GET', '/api/cases');
  const issuesRes = await api('GET', '/api/issues');
  const insightsRes = await api('GET', '/api/insights/dashboard');

  console.log(`   Cases:  ${casesRes.cases?.length || 0}`);
  console.log(`   Issues: ${issuesRes.issues?.length || 0}`);
  console.log(`   Secrets caught: ${insightsRes.secretsCaught || 0}`);

  console.log('\n--- Done! ---');
  console.log('Login with: demo@vaulttrace.dev / demo1234');
  console.log('\nThings to test:');
  console.log('  - Triage tab: progressive disclosure (click "Details")');
  console.log('  - Cases tab: "By Case" vs "By Issue" toggle');
  console.log('  - Cases tab: "Compare Logs" button for inline diff');
  console.log('  - Cases tab: open any case -> see triage results + icon toolbar');
  console.log('  - Insights tab: severity donut, top issues bar chart');
  console.log('  - Redaction: cases with secrets show redaction preview');
  console.log('  - Issue grouping: OOM cases + Go panic cases share signatures');
  console.log('  - Click an issue in Insights -> navigates to Cases "By Issue" view');
}

seed().catch(console.error);
