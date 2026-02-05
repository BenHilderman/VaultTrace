const API = '';
let currentUser = null;
let currentView = 'newCase';
let currentCaseId = null;
let isPremium = false;
let pendingAttempts = []; // attempts added before saving

// streaming helper

function fetchStream(url, body, { onToken, onParsed, onDone, onError }) {
  fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }).then(async (res) => {
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: 'Stream request failed' }));
      if (onError) onError(err.error || 'Stream request failed');
      return;
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop();
      for (const line of lines) {
        if (!line.startsWith('data: ')) continue;
        const payload = line.slice(6);
        if (payload === '[DONE]') { if (onDone) onDone(); return; }
        try {
          const data = JSON.parse(payload);
          if (data.error) { if (onError) onError(data.error); return; }
          if (data.token !== undefined) { if (onToken) onToken(data.token); }
          else if (data.parsed !== undefined) { if (onParsed) onParsed(data.parsed); }
          else if (data.response !== undefined) { if (onParsed) onParsed(data.response); }
        } catch {}
      }
    }
    if (onDone) onDone();
  }).catch((err) => {
    if (onError) onError(err.message);
  });
}

function skeletonHTML() {
  return `<div class="skeleton-loading"><div class="skeleton skeleton-title"></div><div class="skeleton skeleton-line"></div><div class="skeleton skeleton-line"></div></div>`;
}

function showNotification(msg, type = 'success') {
  const existing = document.querySelector('.notification');
  if (existing) existing.remove();
  const el = document.createElement('div');
  el.className = `notification notification-${type}`;
  el.textContent = msg;
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 3000);
}

// ==================== AUTH ====================

let isSignUp = false;
let authState = 'normal'; // 'normal' | 'login2fa' | 'setup2fa'
let pending2FALogin = null;
const authForm = document.getElementById('authForm');
const authToggle = document.getElementById('authToggle');
const authToggleText = document.getElementById('authToggleText');
const authSubmit = document.getElementById('authSubmit');
const authError = document.getElementById('authError');

function resetAuthState() {
  authState = 'normal';
  pending2FALogin = null;
  document.getElementById('totpLoginStep').style.display = 'none';
  document.getElementById('totpSetupStep').style.display = 'none';
  document.getElementById('authEmail').disabled = false;
  document.getElementById('authPassword').disabled = false;
  authError.textContent = '';
}

authToggle.addEventListener('click', (e) => {
  e.preventDefault();
  isSignUp = !isSignUp;
  authSubmit.textContent = isSignUp ? 'Sign Up' : 'Sign In';
  authToggleText.textContent = isSignUp ? 'Already have an account?' : "Don't have an account?";
  authToggle.textContent = isSignUp ? 'Sign In' : 'Sign Up';
  resetAuthState();
});

authForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  authError.textContent = '';

  try {
    // State: verifying 2FA setup code after signup
    if (authState === 'setup2fa') {
      const code = document.getElementById('totpSetupCode').value;
      if (!code || code.length !== 6) { authError.textContent = 'Enter the 6-digit code'; return; }
      const res = await fetch('/api/auth/2fa/verify', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      currentUser = data.user;
      resetAuthState();
      showMainScreen();
      return;
    }

    // State: verifying 2FA login code
    if (authState === 'login2fa') {
      const totpCode = document.getElementById('authTotpCode').value;
      if (!totpCode || totpCode.length !== 6) { authError.textContent = 'Enter the 6-digit code'; return; }
      const res = await fetch('/api/auth/signin', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...pending2FALogin, totpCode }) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      currentUser = data.user;
      resetAuthState();
      showMainScreen();
      return;
    }

    // Normal signup/signin
    const email = document.getElementById('authEmail').value;
    const password = document.getElementById('authPassword').value;
    const endpoint = isSignUp ? '/api/auth/signup' : '/api/auth/signin';
    const body = { email, password };
    const res = await fetch(endpoint, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    // Signup requires 2FA setup
    if (data.setup2FA) {
      authState = 'setup2fa';
      document.getElementById('authEmail').disabled = true;
      document.getElementById('authPassword').disabled = true;
      document.getElementById('totpSetupStep').style.display = 'block';
      document.getElementById('totpQrImg').src = data.qrDataUrl;
      document.getElementById('totpManualSecret').textContent = data.secret;
      document.getElementById('totpSetupCode').focus();
      authSubmit.textContent = 'Verify & Complete Setup';
      return;
    }

    // Login requires 2FA code
    if (data.requires2FA) {
      authState = 'login2fa';
      pending2FALogin = { email, password };
      document.getElementById('authEmail').disabled = true;
      document.getElementById('authPassword').disabled = true;
      document.getElementById('totpLoginStep').style.display = 'block';
      document.getElementById('authTotpCode').focus();
      authSubmit.textContent = 'Verify';
      return;
    }

    currentUser = data.user;
    resetAuthState();
    showMainScreen();
  } catch (err) {
    authError.textContent = err.message;
  }
});

document.getElementById('signOutBtn').addEventListener('click', async () => {
  await fetch('/api/auth/signout', { method: 'POST' });
  currentUser = null;
  document.getElementById('authScreen').classList.add('active');
  document.getElementById('mainScreen').classList.remove('active');
});

// typing demo
const typingPhrases = [
  "ERROR OOMKilled pod payment-api-7b9f4 (exit 137)...",
  "Traceback: ConnectionError: timeout after 30s...",
  "[REDACTED] 3 secrets found, encrypted at rest...",
  "Signature: a1b2c3d4 — 5 cases grouped...",
  "FATAL: database connection pool exhausted..."
];

let phraseIndex = 0, charIndex = 0, isDeleting = false;
const typingDemo = document.getElementById('typingDemo');

function typePhrase() {
  const phrase = typingPhrases[phraseIndex];
  if (!isDeleting) {
    typingDemo.textContent = phrase.substring(0, charIndex + 1);
    charIndex++;
    if (charIndex === phrase.length) {
      setTimeout(() => { isDeleting = true; typePhrase(); }, 2000);
      return;
    }
    setTimeout(typePhrase, 30 + Math.random() * 20);
  } else {
    typingDemo.textContent = phrase.substring(0, charIndex - 1);
    charIndex--;
    if (charIndex === 0) {
      isDeleting = false;
      phraseIndex = (phraseIndex + 1) % typingPhrases.length;
      setTimeout(typePhrase, 500);
      return;
    }
    setTimeout(typePhrase, 15);
  }
}
typePhrase();

// ==================== NAV ====================

const navIndicator = document.querySelector('.nav-indicator');

function moveIndicator(btn) {
  if (!navIndicator || !btn) return;
  const nav = btn.parentElement;
  const navRect = nav.getBoundingClientRect();
  const btnRect = btn.getBoundingClientRect();
  navIndicator.style.left = (btnRect.left - navRect.left) + 'px';
  navIndicator.style.width = btnRect.width + 'px';
}

requestAnimationFrame(() => {
  const activeBtn = document.querySelector('.nav-btn.active');
  if (activeBtn) moveIndicator(activeBtn);
});
window.addEventListener('resize', () => {
  const activeBtn = document.querySelector('.nav-btn.active');
  if (activeBtn) moveIndicator(activeBtn);
});

document.querySelectorAll('.nav-btn').forEach(btn => {
  btn.addEventListener('click', () => switchView(btn.dataset.view));
});

const viewOrder = { newCase: 0, cases: 1, insights: 2 };

function switchView(view) {
  const oldIndex = viewOrder[currentView] || 0;
  const newIndex = viewOrder[view] || 0;
  const direction = newIndex > oldIndex ? 'right' : 'left';

  document.querySelectorAll('.view').forEach(v => v.classList.remove('active', 'slide-from-left', 'slide-from-right'));
  currentView = view;
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
  const activeBtn = document.querySelector(`.nav-btn[data-view="${view}"]`);
  activeBtn.classList.add('active');
  moveIndicator(activeBtn);

  const el = document.getElementById(`${view}View`);
  el.classList.add('active', `slide-from-${direction}`);
  if (view === 'cases') loadCases();
  if (view === 'insights') loadInsights();
}

async function showMainScreen() {
  document.getElementById('authScreen').classList.remove('active');
  document.getElementById('mainScreen').classList.add('active');
  // Name intentionally not displayed for privacy
  requestAnimationFrame(() => {
    const activeBtn = document.querySelector('.nav-btn.active');
    if (activeBtn) moveIndicator(activeBtn);
  });
  if (window._checkApiKey) window._checkApiKey();
  loadPrivacyToggle();
}

// ==================== API KEY MODAL ====================

function updateAIButtonStates() {
  const headerBtn = document.getElementById('apiKeyHeaderBtn');
  if (headerBtn) headerBtn.style.display = isPremium ? 'none' : 'inline-flex';
}

function openApiKeyModal() {
  const overlay = document.getElementById('apiKeyOverlay');
  if (overlay) overlay.style.display = 'flex';
}

function closeApiKeyModal() {
  const overlay = document.getElementById('apiKeyOverlay');
  if (overlay) overlay.style.display = 'none';
}

(function initApiKeySetup() {
  const overlay = document.getElementById('apiKeyOverlay');
  const input = document.getElementById('apiKeyInput');
  const saveBtn = document.getElementById('apiKeySaveBtn');
  const skipBtn = document.getElementById('apiKeySkip');
  const closeBtn = document.getElementById('apiModalClose');
  const errorEl = document.getElementById('apiKeyError');
  const headerBtn = document.getElementById('apiKeyHeaderBtn');
  if (!overlay) return;

  async function checkApiKey() {
    try {
      const res = await fetch('/api/settings/has-key');
      const data = await res.json();
      isPremium = !!data.premium;
    } catch { isPremium = false; }
    updateAIButtonStates();
  }

  saveBtn.addEventListener('click', async () => {
    const key = input.value.trim();
    if (!key) { errorEl.textContent = 'Please paste your API key'; return; }
    errorEl.textContent = '';
    saveBtn.textContent = 'Saving...';
    saveBtn.disabled = true;
    try {
      const res = await fetch('/api/settings/api-key', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ apiKey: key }) });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      isPremium = true;
      updateAIButtonStates();
      closeApiKeyModal();
      showNotification('Key saved! You now have upgraded AI responses.');
    } catch (err) {
      errorEl.textContent = err.message;
    } finally {
      saveBtn.textContent = 'Save Key';
      saveBtn.disabled = false;
    }
  });

  skipBtn.addEventListener('click', closeApiKeyModal);
  closeBtn.addEventListener('click', closeApiKeyModal);
  if (headerBtn) headerBtn.addEventListener('click', openApiKeyModal);
  overlay.addEventListener('click', (e) => { if (e.target === overlay) closeApiKeyModal(); });
  window._checkApiKey = checkApiKey;
})();

// auto-login check
(async () => {
  try {
    const res = await fetch('/api/auth/me');
    const data = await res.json();
    if (data.user) { currentUser = data.user; showMainScreen(); }
  } catch {}
})();

// ==================== PRIVACY TOGGLE ====================

async function loadPrivacyToggle() {
  try {
    const res = await fetch('/api/settings/privacy');
    const data = await res.json();
    document.getElementById('aiToggle').checked = data.aiEnabled !== false;
  } catch {}
}

document.getElementById('aiToggle').addEventListener('change', async (e) => {
  try {
    await fetch('/api/settings/privacy', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ aiEnabled: e.target.checked })
    });
  } catch {}
});

// ==================== REDACTION PREVIEW ====================

let redactionDebounce = null;

document.getElementById('caseRawInput').addEventListener('input', () => {
  clearTimeout(redactionDebounce);
  redactionDebounce = setTimeout(updateRedactionPreview, 300);
});

async function updateRedactionPreview() {
  const rawInput = document.getElementById('caseRawInput').value.trim();
  const section = document.getElementById('redactionPreviewSection');
  const previewEl = document.getElementById('redactionPreview');
  const statsEl = document.getElementById('redactionStats');

  if (!rawInput) {
    section.style.display = 'none';
    return;
  }

  try {
    const res = await fetch('/api/redact/preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: rawInput })
    });
    const data = await res.json();

    if (data.redactions && data.redactions.length > 0) {
      section.style.display = 'block';
      previewEl.innerHTML = renderRedactionDiff(rawInput, data.diffRanges || [], data.sanitized);
      statsEl.innerHTML = `<span class="secret-badge">${data.redactions.length} secret${data.redactions.length > 1 ? 's' : ''} found</span>`;
    } else {
      section.style.display = 'block';
      previewEl.innerHTML = `<span style="color:var(--vault-green);">No secrets detected</span>`;
      statsEl.innerHTML = `<span class="sanitized-badge">Clean</span>`;
    }
  } catch {
    section.style.display = 'none';
  }
}

function renderRedactionDiff(originalText, diffRanges, sanitized) {
  if (!diffRanges || diffRanges.length === 0) {
    return escapeHtml(sanitized || originalText);
  }

  // Build HTML by walking through the sanitized text and highlighting redacted ranges
  // diffRanges are [{start, end, replacement, type}] relative to the original text
  // We show the sanitized text with replacement tokens highlighted
  let html = '';
  let lastEnd = 0;
  const sorted = [...diffRanges].sort((a, b) => a.start - b.start);

  for (const range of sorted) {
    // Add text before this redaction
    if (range.start > lastEnd) {
      html += escapeHtml(originalText.substring(lastEnd, range.start));
    }
    // Add the redacted replacement highlighted
    html += `<span class="redacted-span">${escapeHtml(range.replacement)}</span>`;
    lastEnd = range.end;
  }
  // Add remaining text
  if (lastEnd < originalText.length) {
    html += escapeHtml(originalText.substring(lastEnd));
  }
  return html;
}

// ==================== FILE DRAG & DROP ====================

(function initDragDrop() {
  const textarea = document.getElementById('caseRawInput');
  const ALLOWED_EXTENSIONS = ['.log', '.txt', '.json', '.crash', '.out', '.err', '.trace', '.xml', '.csv', '.yml', '.yaml', '.stacktrace', '.py', '.js', '.ts', '.jsx', '.tsx', '.java', '.go', '.rs', '.rb', '.php', '.cs', '.cpp', '.c', '.h', '.swift', '.kt', '.scala', '.sh', '.bash', '.zsh', '.toml', '.ini', '.cfg', '.conf', '.env', '.dockerfile', '.tf', '.hcl', '.sql', '.graphql', '.proto', '.md'];

  textarea.addEventListener('dragover', (e) => {
    e.preventDefault();
    e.stopPropagation();
    textarea.classList.add('drop-active');
  });

  textarea.addEventListener('dragleave', (e) => {
    e.preventDefault();
    e.stopPropagation();
    textarea.classList.remove('drop-active');
  });

  textarea.addEventListener('drop', (e) => {
    e.preventDefault();
    e.stopPropagation();
    textarea.classList.remove('drop-active');

    const files = e.dataTransfer.files;
    if (!files.length) return;

    const file = files[0];
    if (file.size > 2 * 1024 * 1024) {
      showNotification('File too large. Max 2 MB.', 'error');
      return;
    }
    const ext = '.' + file.name.split('.').pop().toLowerCase();
    if (!ALLOWED_EXTENSIONS.includes(ext) && file.type !== 'text/plain' && !file.type.startsWith('application/json')) {
      showNotification('Unsupported file type. Use .log, .txt, .json, .crash, .out files.', 'error');
      return;
    }

    const reader = new FileReader();
    reader.onload = (ev) => {
      const content = ev.target.result;
      textarea.value = textarea.value ? textarea.value + '\n' + content : content;
      updateRedactionPreview();
      showNotification(`Loaded ${file.name}`);
    };
    reader.onerror = () => showNotification('Failed to read file', 'error');
    reader.readAsText(file);
  });
})();

// ==================== COPY SANITIZED ====================

document.getElementById('copySanitizedBtn').addEventListener('click', async () => {
  if (!currentCaseId) { showNotification('Save the case first', 'error'); return; }
  try {
    const res = await fetch(`/api/cases/${currentCaseId}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    await navigator.clipboard.writeText(data.case.sanitized_text || '');
    showNotification('Sanitized text copied to clipboard');
  } catch (err) {
    showNotification('Copy failed: ' + err.message, 'error');
  }
});

// ==================== TRIAGE WIZARD ====================

function collectTriageContext() {
  const where = document.getElementById('wizWhere').value;
  const when = document.getElementById('wizWhen').value;
  const repro = document.getElementById('wizRepro').value;
  const impact = document.getElementById('wizImpact').value;
  const changed = document.getElementById('wizChanged').value.trim();

  const ctx = {};
  if (where) ctx.where = where;
  if (when) ctx.when = when;
  if (repro) ctx.reproducible = repro;
  if (impact) ctx.impact = impact;
  if (changed) ctx.changed = changed;

  return Object.keys(ctx).length > 0 ? ctx : null;
}

function resetTriageWizard() {
  document.getElementById('wizWhere').value = '';
  document.getElementById('wizWhen').value = '';
  document.getElementById('wizRepro').value = '';
  document.getElementById('wizImpact').value = '';
  document.getElementById('wizChanged').value = '';
}

// ==================== CASE FORM ====================

async function saveCase(andAnalyze = false) {
  const rawInput = document.getElementById('caseRawInput').value.trim();
  const title = document.getElementById('caseTitle').value.trim();
  const category = document.getElementById('caseCategory').value;
  const envOS = document.getElementById('envOS').value.trim();
  const envVersion = document.getElementById('envVersion').value.trim();
  const envRepo = document.getElementById('envRepo').value.trim();

  if (!rawInput) { showNotification('Paste some logs or error output', 'error'); return; }

  const environment = {};
  if (envOS) environment.os = envOS;
  if (envVersion) environment.version = envVersion;
  if (envRepo) environment.repo = envRepo;

  const triageContext = collectTriageContext();

  try {
    const method = currentCaseId ? 'PUT' : 'POST';
    const url = currentCaseId ? `/api/cases/${currentCaseId}` : '/api/cases';
    const body = {
      title: title || undefined,
      rawInput,
      category: category || undefined,
      environment: Object.keys(environment).length > 0 ? environment : undefined,
      triageContext: triageContext || undefined,
    };

    // For new cases, include pending attempts
    if (!currentCaseId && pendingAttempts.length > 0) {
      body.whatITried = pendingAttempts[0].whatITried;
    }

    const res = await fetch(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    const caseData = data.case;
    currentCaseId = caseData.id;
    showNotification('Case saved!');

    // Save remaining pending attempts
    if (pendingAttempts.length > (currentCaseId ? 0 : 1)) {
      const startIdx = currentCaseId ? 0 : 1;
      for (let i = startIdx; i < pendingAttempts.length; i++) {
        try {
          await fetch(`/api/cases/${currentCaseId}/attempts`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(pendingAttempts[i])
          });
        } catch {}
      }
    }
    pendingAttempts = [];

    // Show triage panel
    document.getElementById('triageResults').style.display = 'grid';

    // If the case came back with derived triage data, render it
    if (caseData.derived) {
      try {
        const derived = typeof caseData.derived === 'string' ? JSON.parse(caseData.derived) : caseData.derived;
        renderTriageResults(derived);
      } catch {}
    }

    // Load similar cases
    loadSimilarCases(currentCaseId);

    // If analyze requested, trigger AI
    if (andAnalyze) {
      const aiEnabled = document.getElementById('aiToggle').checked;
      if (!aiEnabled) {
        showNotification('AI analysis is disabled. Enable it in the privacy toggle.', 'error');
      } else {
        await runAnalysis(currentCaseId);
      }
    }
  } catch (err) {
    showNotification(err.message, 'error');
  }
}

document.getElementById('saveCaseBtn').addEventListener('click', () => saveCase(false));
document.getElementById('saveAnalyzeBtn').addEventListener('click', () => saveCase(true));

// ==================== ATTEMPTS (PRE-SAVE) ====================

let attemptCount = 0;

document.getElementById('addAttemptBtn').addEventListener('click', () => {
  const whatITried = document.getElementById('attemptInput').value.trim();
  const expectedResult = document.getElementById('attemptExpectedInput').value.trim();
  const result = document.getElementById('attemptResultInput').value.trim();
  if (!whatITried) return;

  if (currentCaseId) {
    fetch(`/api/cases/${currentCaseId}/attempts`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ whatITried, expectedResult: expectedResult || undefined, result: result || undefined })
    }).then(res => res.json()).then(data => {
      if (data.attempt) {
        appendAttemptCard(data.attempt);
        attemptCount++;
        updateSuggestBtn();
        showNotification('Attempt added');
      }
    }).catch(() => showNotification('Failed to add attempt', 'error'));
  } else {
    const attempt = { whatITried, expectedResult: expectedResult || undefined, result: result || undefined };
    pendingAttempts.push(attempt);
    appendAttemptCard(attempt);
    attemptCount++;
    updateSuggestBtn();
  }

  document.getElementById('attemptInput').value = '';
  document.getElementById('attemptExpectedInput').value = '';
  document.getElementById('attemptResultInput').value = '';
});

function updateSuggestBtn() {
  const btn = document.getElementById('suggestExperimentBtn');
  if (attemptCount >= 2 && currentCaseId) {
    btn.style.display = 'inline-flex';
  } else {
    btn.style.display = 'none';
  }
}

document.getElementById('suggestExperimentBtn').addEventListener('click', async () => {
  if (!currentCaseId) return;
  const btn = document.getElementById('suggestExperimentBtn');
  const container = document.getElementById('experimentSuggestion');
  btn.textContent = 'Thinking...';
  btn.disabled = true;
  try {
    const res = await fetch(`/api/cases/${currentCaseId}/suggest-experiment`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    const s = data.suggestion;
    container.style.display = 'block';
    container.innerHTML = `
      <div class="experiment-suggestion-card">
        <div class="experiment-suggestion-header">AI Suggestion</div>
        <p>${escapeHtml(s.suggestion || '')}</p>
        ${s.rationale ? `<p class="experiment-rationale">${escapeHtml(s.rationale)}</p>` : ''}
      </div>
    `;
  } catch (err) {
    showNotification('Suggestion failed: ' + err.message, 'error');
  } finally {
    btn.textContent = 'AI: Suggest Next Experiment';
    btn.disabled = false;
  }
});

function appendAttemptCard(attempt) {
  const container = document.getElementById('attemptsList');
  const card = document.createElement('div');
  card.className = 'attempt-card';
  const tried = attempt.whatITried || attempt.what_i_tried || '';
  const expected = attempt.expectedResult || attempt.expected_result || '';
  const result = attempt.result || '';
  const snippet = attempt.logSnippet || attempt.log_snippet || '';
  card.innerHTML = `
    <div class="attempt-tried">${escapeHtml(tried)}</div>
    ${expected ? `<div class="attempt-expected">Expected: ${escapeHtml(expected)}</div>` : ''}
    ${result ? `<div class="attempt-result">Result: ${escapeHtml(result)}</div>` : ''}
    ${snippet ? `<pre class="attempt-snippet">${escapeHtml(snippet)}</pre>` : ''}
  `;
  container.appendChild(card);
}

// ==================== TRIAGE ====================

async function runTriage(caseId) {
  const id = caseId || currentCaseId;
  if (!id) { showNotification('Save the case first', 'error'); return; }

  document.getElementById('timelineContent').innerHTML = skeletonHTML();
  document.getElementById('clustersContent').innerHTML = skeletonHTML();
  document.getElementById('triageResults').style.display = 'grid';

  try {
    const res = await fetch(`/api/cases/${id}/triage`, { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    renderTriageResults(data.triage);
    loadSimilarCases(id);
  } catch (err) {
    showNotification('Triage failed: ' + err.message, 'error');
  }
}

function renderTriageResults(triage) {
  _lastTriage = triage;
  // severity gauge
  const sevEl = document.getElementById('severityDisplay');
  if (triage.severity) {
    const sevColors = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)' };
    const sevPercent = { critical: 95, high: 70, medium: 45, low: 20 };
    const sev = triage.severity;
    const color = sevColors[sev] || 'var(--text-3)';
    const pct = sevPercent[sev] || 50;
    const circumference = 2 * Math.PI * 20;
    const dashoffset = circumference - (pct / 100) * circumference;
    sevEl.innerHTML = `
      <div class="severity-gauge">
        <div class="gauge-ring">
          <svg width="52" height="52" viewBox="0 0 52 52">
            <circle cx="26" cy="26" r="20" fill="none" stroke="var(--border)" stroke-width="4"/>
            <circle cx="26" cy="26" r="20" fill="none" stroke="${color}" stroke-width="4"
              stroke-dasharray="${circumference}" stroke-dashoffset="${dashoffset}"
              stroke-linecap="round" style="transition: stroke-dashoffset 1s var(--ease);"/>
          </svg>
          <div class="gauge-center" style="color:${color}">${sev.substring(0,4).toUpperCase()}</div>
        </div>
        <div class="gauge-info">
          <div class="gauge-title">Severity: ${sev.charAt(0).toUpperCase() + sev.slice(1)}</div>
          <div class="gauge-subtitle">${triage.timeline ? triage.timeline.length : 0} events &middot; ${triage.clusters ? triage.clusters.length : 0} error clusters</div>
        </div>
      </div>
    `;
  }

  // visual timeline
  const timelineEl = document.getElementById('timelineContent');
  if (!triage.timeline || triage.timeline.length === 0) {
    timelineEl.innerHTML = '<p class="empty-state-simple">No timeline events found</p>';
  } else {
    timelineEl.innerHTML = `<div class="visual-timeline">${triage.timeline.map(e => {
      const sevClass = (e.severity === 'critical' || e.severity === 'error') ? 'vt-critical' :
                       (e.severity === 'warning' || e.severity === 'high' || e.severity === 'performance') ? 'vt-warning' : 'vt-info';
      const tagClass = (e.severity === 'critical' || e.severity === 'error') ? 'vt-tag-critical' :
                       (e.severity === 'warning' || e.severity === 'high') ? 'vt-tag-warning' : 'vt-tag-info';
      return `
        <div class="vt-event ${sevClass}">
          <div class="vt-time">${e.timestamp ? new Date(e.timestamp).toLocaleTimeString() : '--:--:--'}<span class="vt-severity-tag ${tagClass}">${e.severity}</span></div>
          <div class="vt-line">${escapeHtml(e.line)}</div>
        </div>`;
    }).join('')}</div>`;
  }

  // clusters
  const clustersEl = document.getElementById('clustersContent');
  if (!triage.clusters || triage.clusters.length === 0) {
    clustersEl.innerHTML = '<p class="empty-state-simple">No error clusters found</p>';
  } else {
    clustersEl.innerHTML = triage.clusters.map((c, i) => `
      <div class="cluster-card">
        <div class="cluster-header" onclick="this.parentElement.classList.toggle('expanded')">
          <span class="cluster-count">${c.count}x</span>
          <span class="cluster-name">${escapeHtml(c.normalized.substring(0, 120))}</span>
        </div>
        <div class="cluster-samples">
          ${c.samples.map(s => `<pre class="cluster-sample">${escapeHtml(s)}</pre>`).join('')}
        </div>
      </div>
    `).join('');
  }

  // visual breakdown panel
  renderVisualBreakdown(triage);
}

function renderVisualBreakdown(triage) {
  const panel = document.getElementById('visualAnalysis');
  const showVisuals = document.getElementById('visualsToggle').checked;
  if (!showVisuals || !triage) { panel.style.display = 'none'; return; }
  panel.style.display = 'block';

  const timeline = triage.timeline || [];
  const clusters = triage.clusters || [];

  // 1. Severity over time — heat strip
  let heatStrip = '';
  if (timeline.length > 0) {
    const sevMap = { critical: 3, error: 3, high: 2, warning: 2, performance: 2, medium: 1, info: 0, low: 0, deploy: 0 };
    const colorMap = { 3: 'var(--sev-critical)', 2: 'var(--sev-high)', 1: 'var(--sev-medium)', 0: 'var(--sev-low)' };
    const segments = timeline.map(e => {
      const lvl = sevMap[e.severity] !== undefined ? sevMap[e.severity] : 0;
      return `<div class="heat-seg" style="background:${colorMap[lvl]}" title="${e.severity}: ${(e.line || '').substring(0, 60)}"></div>`;
    }).join('');
    heatStrip = `
      <div class="viz-card">
        <div class="viz-label">Severity Over Time</div>
        <div class="viz-sublabel">${timeline.length} events — left is earliest, right is latest</div>
        <div class="heat-strip">${segments}</div>
        <div class="heat-legend">
          <span><span class="heat-dot" style="background:var(--sev-low)"></span>Info</span>
          <span><span class="heat-dot" style="background:var(--sev-medium)"></span>Warn</span>
          <span><span class="heat-dot" style="background:var(--sev-high)"></span>High</span>
          <span><span class="heat-dot" style="background:var(--sev-critical)"></span>Critical</span>
        </div>
      </div>`;
  }

  // 2. Error type distribution — mini bar chart
  let errorDist = '';
  if (clusters.length > 0) {
    const maxCount = Math.max(...clusters.map(c => c.count));
    const barColors = ['var(--sev-critical)', 'var(--sev-high)', 'var(--accent)', 'var(--sev-medium)', 'var(--sev-low)'];
    errorDist = `
      <div class="viz-card">
        <div class="viz-label">Error Distribution</div>
        <div class="viz-sublabel">${clusters.reduce((a, c) => a + c.count, 0)} total errors in ${clusters.length} clusters</div>
        <div class="hbar-chart">${clusters.slice(0, 6).map((c, i) => {
          const pct = maxCount > 0 ? (c.count / maxCount * 100).toFixed(0) : 0;
          const label = c.normalized.substring(0, 30).replace(/<TS>\s*/g, '');
          return `<div class="hbar-row">
            <span class="hbar-label" title="${escapeHtml(c.normalized)}">${escapeHtml(label)}</span>
            <div class="hbar-track"><div class="hbar-fill" style="width:${pct}%;background:${barColors[i] || 'var(--accent)'}"></div></div>
            <span class="hbar-value">${c.count}x</span>
          </div>`;
        }).join('')}</div>
      </div>`;
  }

  // 3. Quick stats row
  const errorCount = timeline.filter(e => e.severity === 'critical' || e.severity === 'error').length;
  const warnCount = timeline.filter(e => e.severity === 'warning' || e.severity === 'high' || e.severity === 'performance').length;
  const infoCount = timeline.length - errorCount - warnCount;
  let firstErr = null, lastOk = null;
  for (const e of timeline) {
    if ((e.severity === 'critical' || e.severity === 'error') && !firstErr && e.timestamp) firstErr = e.timestamp;
  }
  for (let i = timeline.length - 1; i >= 0; i--) {
    if ((timeline[i].severity === 'info') && timeline[i].timestamp) { lastOk = timeline[i].timestamp; break; }
  }
  let recoveryTime = '';
  if (firstErr && lastOk) {
    const diffMs = new Date(lastOk) - new Date(firstErr);
    if (diffMs > 0) {
      const mins = Math.floor(diffMs / 60000);
      const secs = Math.floor((diffMs % 60000) / 1000);
      recoveryTime = mins > 0 ? `${mins}m ${secs}s` : `${secs}s`;
    }
  }

  const statsRow = `
    <div class="viz-stats-row">
      <div class="viz-stat"><div class="viz-stat-val" style="color:var(--sev-critical)">${errorCount}</div><div class="viz-stat-lbl">Errors</div></div>
      <div class="viz-stat"><div class="viz-stat-val" style="color:var(--sev-high)">${warnCount}</div><div class="viz-stat-lbl">Warnings</div></div>
      <div class="viz-stat"><div class="viz-stat-val" style="color:var(--text-3)">${infoCount}</div><div class="viz-stat-lbl">Info</div></div>
      <div class="viz-stat"><div class="viz-stat-val" style="color:var(--accent)">${clusters.length}</div><div class="viz-stat-lbl">Clusters</div></div>
      ${recoveryTime ? `<div class="viz-stat"><div class="viz-stat-val" style="color:var(--vault-green)">${recoveryTime}</div><div class="viz-stat-lbl">Recovery</div></div>` : ''}
    </div>`;

  panel.innerHTML = statsRow + heatStrip + errorDist;
}

document.getElementById('runTriageBtn').addEventListener('click', () => runTriage());

// visuals toggle — re-render when toggled
let _lastTriage = null;
document.getElementById('visualsToggle').addEventListener('change', () => {
  if (_lastTriage) renderVisualBreakdown(_lastTriage);
});

// ==================== AI ANALYSIS ====================

document.getElementById('analyzeBtn').addEventListener('click', async () => {
  if (!currentCaseId) { showNotification('Save the case first', 'error'); return; }
  const aiEnabled = document.getElementById('aiToggle').checked;
  if (!aiEnabled) { showNotification('AI analysis is disabled', 'error'); return; }
  await runAnalysis(currentCaseId);
});

async function runAnalysis(caseId) {
  const container = document.getElementById('analysisContent');
  container.innerHTML = '';

  const streamCard = document.createElement('div');
  streamCard.className = 'stream-card';
  const cursor = document.createElement('span');
  cursor.className = 'stream-cursor';
  streamCard.appendChild(cursor);
  container.appendChild(streamCard);

  let fullText = '';
  fetchStream('/api/stream/analyze', { caseId }, {
    onToken(token) {
      fullText += token;
      streamCard.insertBefore(document.createTextNode(token), cursor);
    },
    onParsed(analysis) {
      streamCard.remove();
      const fix = analysis.fix || {};
      const immediate = fix.immediate || analysis.nextSteps || [];
      const permanent = fix.permanent || [];
      const evidence = analysis.evidence || [];
      const tags = analysis.tags || [];

      // Parse severity level and justification
      const sevRaw = typeof analysis.severity === 'string' ? analysis.severity : '';
      const sevLevel = sevRaw.split(/[\s—–-]/)[0].toLowerCase().trim();
      const sevJustification = sevRaw.replace(/^[a-zA-Z]+[\s—–-]*/, '').trim();
      const sevColorMap = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)' };
      const sevColor = sevColorMap[sevLevel] || 'var(--accent)';

      container.innerHTML = `
        <div class="analysis-card">
          <!-- Header with severity -->
          <div class="analysis-visual-header">
            <div class="analysis-icon ai-icon">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/>
              </svg>
            </div>
            <div class="analysis-header-text">
              <h4>Incident Report</h4>
              <p>AI analysis from sanitized data only${tags.length ? ' &middot; ' + tags.map(t => '<span class="analysis-tag">' + escapeHtml(t) + '</span>').join(' ') : ''}</p>
            </div>
            ${sevLevel ? `<div class="analysis-sev-pill" style="background:${sevColor};color:#fff;">${sevLevel.toUpperCase()}</div>` : ''}
          </div>

          <!-- Summary -->
          <div class="analysis-section"><p class="analysis-summary-text">${escapeHtml(analysis.summary || '')}</p></div>

          <!-- ERROR BLOCK: Root Cause + Evidence (the "what went wrong" zone) -->
          <div class="analysis-error-block">
            <div class="analysis-error-label">
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>
              </svg>
              Root Cause
            </div>
            <p class="analysis-error-text">${escapeHtml(analysis.rootCause || 'No root cause identified')}</p>
            ${analysis.impact ? `<div class="analysis-impact-row"><span class="analysis-impact-label">Impact:</span> ${escapeHtml(analysis.impact)}</div>` : ''}
            ${sevJustification ? `<div class="analysis-sev-reason"><span style="color:${sevColor};font-weight:700;">${sevLevel.toUpperCase()}</span> — ${escapeHtml(sevJustification)}</div>` : ''}
            ${evidence.length ? `
              <div class="analysis-evidence-block">
                <div class="analysis-evidence-label">Evidence from logs</div>
                ${evidence.map(e => `<pre class="evidence-line">${escapeHtml(e)}</pre>`).join('')}
              </div>
            ` : ''}
          </div>

          <!-- FIX BLOCK: Immediate + Prevention (the "how to fix it" zone) -->
          ${immediate.length || permanent.length ? `
            <div class="analysis-fix-block">
              <div class="analysis-fix-label">
                <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/>
                </svg>
                How to Fix
              </div>
              ${immediate.length ? `
                <div class="fix-subsection">
                  <div class="fix-subsection-title">Do this now</div>
                  <div class="fix-steps">
                    ${immediate.map((s, i) => `
                      <div class="fix-step">
                        <span class="fix-step-num">${i + 1}</span>
                        <span class="fix-step-text">${escapeHtml(s)}</span>
                      </div>
                    `).join('')}
                  </div>
                </div>
              ` : ''}
              ${permanent.length ? `
                <div class="fix-subsection">
                  <div class="fix-subsection-title">Prevent it from happening again</div>
                  <div class="fix-steps fix-steps-prevention">
                    ${permanent.map((s, i) => `
                      <div class="fix-step">
                        <span class="fix-step-num fix-step-prevent">${i + 1}</span>
                        <span class="fix-step-text">${escapeHtml(s)}</span>
                      </div>
                    `).join('')}
                  </div>
                </div>
              ` : ''}
            </div>
          ` : ''}

          <!-- PRIVACY PROOF: show what AI received -->
          <div class="privacy-proof-block" id="privacyProofBlock">
            <div class="privacy-proof-loading">Loading privacy proof...</div>
          </div>
        </div>
      `;

      // Fetch and render the privacy proof
      renderPrivacyProof(caseId);
    },
    onError(msg) { container.innerHTML = `<p class="error-text">Analysis failed: ${escapeHtml(msg)}</p>`; },
  });
}

// ==================== PRIVACY PROOF ====================

async function renderPrivacyProof(caseId) {
  const block = document.getElementById('privacyProofBlock');
  if (!block) return;
  try {
    const res = await fetch(`/api/cases/${caseId}`, { credentials: 'same-origin' });
    if (!res.ok) throw new Error('Failed to load case');
    const { case: c } = await res.json();

    let redactions = [];
    if (c.redaction_summary_json) {
      try { redactions = JSON.parse(c.redaction_summary_json); } catch {}
    }

    const sanitized = c.sanitized_text || '';
    const redactedTokens = sanitized.match(/\[REDACTED_[A-Z_]+\]/g) || [];
    const tokenCounts = {};
    redactedTokens.forEach(t => { tokenCounts[t] = (tokenCounts[t] || 0) + 1; });

    const hasRedactions = redactions.length > 0 || redactedTokens.length > 0;

    block.innerHTML = `
      <button class="privacy-proof-toggle" onclick="this.parentElement.classList.toggle('expanded')">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>
        </svg>
        <span class="privacy-proof-title">Privacy Proof</span>
        <span class="privacy-proof-summary">${hasRedactions
          ? `${redactedTokens.length} secret${redactedTokens.length !== 1 ? 's' : ''} stripped before AI saw your data`
          : 'No secrets detected — raw text was clean'}</span>
        <svg class="privacy-proof-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <polyline points="6 9 12 15 18 9"/>
        </svg>
      </button>
      <div class="privacy-proof-body">
        ${hasRedactions ? `
          <div class="privacy-proof-section">
            <div class="privacy-proof-section-title">What was stripped</div>
            <div class="privacy-proof-chips">
              ${Object.entries(tokenCounts).map(([token, count]) => `
                <span class="privacy-proof-chip">${escapeHtml(token)} <span class="chip-count">&times;${count}</span></span>
              `).join('')}
            </div>
          </div>
        ` : ''}
        <div class="privacy-proof-section">
          <div class="privacy-proof-section-title">Exact text sent to AI</div>
          <pre class="privacy-proof-pre">${escapeHtml(sanitized.substring(0, 4000)).replace(/\[REDACTED_[A-Z_]+\]/g, '<mark class="redacted-highlight">$&</mark>')}</pre>
        </div>
      </div>
    `;
  } catch (err) {
    block.innerHTML = `<div class="privacy-proof-error">Could not load privacy proof</div>`;
  }
}

// ==================== EXPORT INTEGRATIONS ====================

document.getElementById('exportBtn').addEventListener('click', () => {
  const dd = document.getElementById('exportDropdown');
  dd.style.display = dd.style.display === 'none' ? 'block' : 'none';
});

// Close dropdown on outside click
document.addEventListener('click', (e) => {
  if (!e.target.closest('.export-dropdown-wrap')) {
    document.getElementById('exportDropdown').style.display = 'none';
  }
});

document.querySelectorAll('.export-option').forEach(btn => {
  btn.addEventListener('click', async () => {
    document.getElementById('exportDropdown').style.display = 'none';
    if (!currentCaseId) { showNotification('Save the case first', 'error'); return; }
    const format = btn.dataset.format;
    try {
      const res = await fetch(`/api/cases/${currentCaseId}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error);
      const c = data.case;

      let text;
      if (format === 'markdown') {
        const expRes = await fetch(`/api/cases/${currentCaseId}/export`);
        const expData = await expRes.json();
        text = expData.markdown;
        // Download as file
        const blob = new Blob([text], { type: 'text/markdown' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `case-${currentCaseId}.md`;
        a.click();
        URL.revokeObjectURL(url);
        showNotification('Exported markdown file!');
        return;
      } else if (format === 'github') {
        text = formatForGitHub(c);
      } else if (format === 'jira') {
        text = formatForJira(c);
      } else if (format === 'slack') {
        text = formatForSlack(c);
      }

      await navigator.clipboard.writeText(text);
      showNotification(`Copied ${format} format to clipboard`);
    } catch (err) {
      showNotification('Export failed: ' + err.message, 'error');
    }
  });
});

function formatForGitHub(c) {
  let md = `## ${c.title || 'Debug Case'}\n\n`;
  md += `**Severity:** ${c.severity || 'N/A'} | **Language:** ${c.language || 'N/A'} | **Category:** ${c.category || 'N/A'}\n\n`;
  md += `### Description\n\`\`\`\n${(c.sanitized_text || '').substring(0, 3000)}\n\`\`\`\n\n`;
  if (c.ai_summary) md += `### Analysis\n${c.ai_summary}\n\n`;
  md += `### Environment\n`;
  if (c.environment_json) {
    try {
      const env = typeof c.environment_json === 'string' ? JSON.parse(c.environment_json) : c.environment_json;
      if (env.os) md += `- **OS/Runtime:** ${env.os}\n`;
      if (env.version) md += `- **Version:** ${env.version}\n`;
      if (env.repo) md += `- **Repo:** ${env.repo}\n`;
    } catch {}
  }
  md += `\n---\n*Generated by VaultTrace (sanitized — no secrets included)*`;
  return md;
}

function formatForJira(c) {
  let text = `h2. ${c.title || 'Debug Case'}\n\n`;
  text += `*Severity:* ${c.severity || 'N/A'} | *Language:* ${c.language || 'N/A'} | *Category:* ${c.category || 'N/A'}\n\n`;
  text += `h3. Sanitized Logs\n{code}\n${(c.sanitized_text || '').substring(0, 3000)}\n{code}\n\n`;
  if (c.ai_summary) text += `h3. AI Analysis\n${c.ai_summary}\n\n`;
  text += `----\n_Generated by VaultTrace (sanitized)_`;
  return text;
}

function formatForSlack(c) {
  const sevEmoji = { critical: ':red_circle:', high: ':orange_circle:', medium: ':large_yellow_circle:', low: ':white_circle:' };
  const emoji = sevEmoji[c.severity] || ':mag:';
  let text = `${emoji} *${c.title || 'Debug Case'}*\n`;
  text += `Severity: \`${c.severity || 'N/A'}\` | Lang: \`${c.language || 'N/A'}\` | Category: \`${c.category || 'N/A'}\`\n\n`;
  text += `\`\`\`\n${(c.sanitized_text || '').substring(0, 2000)}\n\`\`\`\n`;
  if (c.ai_summary) text += `\n> ${c.ai_summary.replace(/\n/g, '\n> ')}\n`;
  text += `\n_VaultTrace (sanitized)_`;
  return text;
}

// ==================== SIMILAR CASES ====================

async function loadSimilarCases(caseId) {
  const container = document.getElementById('similarList');
  try {
    const res = await fetch(`/api/cases/${caseId}/similar`);
    const data = await res.json();
    if (!data.results || data.results.length === 0) {
      container.innerHTML = '<p class="empty-state-simple">No similar cases found</p>';
      return;
    }
    container.innerHTML = data.results.slice(0, 5).map(r => `
      <div class="similar-card" onclick="loadCaseIntoForm('${r.id}')">
        <div class="similar-header">
          <span class="similar-title">${escapeHtml(r.title || 'Untitled')}</span>
          <span class="similarity-badge">${(r.similarity * 100).toFixed(0)}%</span>
        </div>
        <span class="similar-meta">${r.language || ''} ${r.severity ? '| ' + r.severity : ''} | ${new Date(r.createdAt).toLocaleDateString()}</span>
      </div>
    `).join('');
  } catch {
    container.innerHTML = '<p class="empty-state-simple">Failed to load similar cases</p>';
  }
}

// ==================== CASES LIST ====================

let casesSearchDebounce = null;

document.getElementById('casesSearchInput').addEventListener('input', () => {
  clearTimeout(casesSearchDebounce);
  casesSearchDebounce = setTimeout(loadCases, 300);
});

document.getElementById('filterLanguage').addEventListener('change', loadCases);
document.getElementById('filterCategory').addEventListener('change', loadCases);
document.getElementById('filterSeverity').addEventListener('change', loadCases);

document.getElementById('filterHasSecrets').addEventListener('click', function() {
  this.classList.toggle('active');
  loadCases();
});

async function loadCases() {
  const container = document.getElementById('casesList');
  const search = document.getElementById('casesSearchInput').value.trim();
  const language = document.getElementById('filterLanguage').value;
  const category = document.getElementById('filterCategory').value;
  const severity = document.getElementById('filterSeverity').value;
  const hasSecrets = document.getElementById('filterHasSecrets').classList.contains('active');

  const params = new URLSearchParams();
  if (search) params.set('search', search);
  if (language) params.set('language', language);
  if (category) params.set('category', category);
  if (severity) params.set('severity', severity);
  if (hasSecrets) params.set('hasSecrets', 'true');

  try {
    const res = await fetch(`/api/cases?${params}`);
    const data = await res.json();
    if (!data.cases || data.cases.length === 0) {
      container.innerHTML = '<div class="empty-state-simple">No cases found. Create one to get started.</div>';
      return;
    }
    renderCasesList(data.cases);
  } catch (err) {
    container.innerHTML = `<p class="error-text">Failed to load cases</p>`;
  }
}

function renderCasesList(cases) {
  const container = document.getElementById('casesList');
  container.innerHTML = cases.map(c => `
    <div class="case-card" data-id="${c.id}">
      <div class="case-card-header">
        <h4>${escapeHtml(c.title || 'Untitled')}</h4>
        <div class="case-card-meta">
          ${c.severity ? `<span class="severity-badge severity-${c.severity}">${c.severity}</span>` : ''}
          <span class="status-badge status-${c.status || 'open'}">${c.status || 'open'}</span>
          ${c.language ? `<span class="case-language">${c.language}</span>` : ''}
          ${c.category ? `<span class="case-category">${c.category}</span>` : ''}
        </div>
      </div>
      <p class="case-preview">${escapeHtml((c.sanitized_text || '').substring(0, 150))}${(c.sanitized_text || '').length > 150 ? '...' : ''}</p>
      <div class="case-card-footer">
        <span class="case-date">${new Date(c.created_at).toLocaleDateString()}</span>
        <div class="case-card-actions">
          <button class="btn btn-ghost btn-sm" onclick="loadCaseIntoForm('${c.id}')">Open</button>
          <button class="btn btn-ghost btn-sm btn-danger" onclick="deleteCase('${c.id}')">Delete</button>
        </div>
      </div>
      ${c.severity ? `<div class="case-severity-strip strip-${c.severity}"></div>` : ''}
    </div>
  `).join('');
}

window.loadCaseIntoForm = async function(id) {
  try {
    const res = await fetch(`/api/cases/${id}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);
    const c = data.case;

    currentCaseId = id;
    document.getElementById('caseTitle').value = c.title || '';
    document.getElementById('caseCategory').value = c.category || '';
    document.getElementById('caseRawInput').value = c.sanitized_text || '';

    // Environment
    if (c.environment_json) {
      try {
        const env = typeof c.environment_json === 'string' ? JSON.parse(c.environment_json) : c.environment_json;
        document.getElementById('envOS').value = env.os || '';
        document.getElementById('envVersion').value = env.version || '';
        document.getElementById('envRepo').value = env.repo || '';
      } catch {}
    } else {
      document.getElementById('envOS').value = '';
      document.getElementById('envVersion').value = '';
      document.getElementById('envRepo').value = '';
    }

    // Load attempts
    const attemptsList = document.getElementById('attemptsList');
    attemptsList.innerHTML = '';
    pendingAttempts = [];
    try {
      const attRes = await fetch(`/api/cases/${id}/attempts`);
      const attData = await attRes.json();
      if (attData.attempts) {
        attData.attempts.forEach(a => appendAttemptCard(a));
      }
    } catch {}

    switchView('newCase');
    document.getElementById('triageResults').style.display = 'grid';

    // If already triaged, render results
    if (c.derived) {
      try {
        const derived = typeof c.derived === 'string' ? JSON.parse(c.derived) : c.derived;
        renderTriageResults(derived);
      } catch {}
      loadSimilarCases(id);
    }

    // If has AI analysis, render it
    if (c.ai_summary) {
      const container = document.getElementById('analysisContent');
      let nextSteps = [];
      if (c.ai_next_steps_json) {
        try {
          nextSteps = typeof c.ai_next_steps_json === 'string' ? JSON.parse(c.ai_next_steps_json) : c.ai_next_steps_json;
        } catch {}
      }
      container.innerHTML = `
        <div class="analysis-card">
          <div class="analysis-section"><h4>AI Summary</h4><p>${escapeHtml(c.ai_summary)}</p></div>
          ${nextSteps.length ? `<div class="analysis-section"><h4>Next Steps</h4><ul>${nextSteps.map(s => `<li>${escapeHtml(s)}</li>`).join('')}</ul></div>` : ''}
        </div>
      `;
    }

    // Update redaction preview
    updateRedactionPreview();
  } catch (err) {
    showNotification(err.message, 'error');
  }
};

window.deleteCase = async function(id) {
  if (!confirm('Delete this case?')) return;
  try {
    const res = await fetch(`/api/cases/${id}`, { method: 'DELETE' });
    if (!res.ok) throw new Error('Delete failed');
    loadCases();
    showNotification('Case deleted');
    if (currentCaseId === id) {
      currentCaseId = null;
      resetCaseForm();
    }
  } catch (err) {
    showNotification(err.message, 'error');
  }
};

function resetCaseForm() {
  document.getElementById('caseTitle').value = '';
  document.getElementById('caseRawInput').value = '';
  document.getElementById('caseCategory').value = '';
  document.getElementById('envOS').value = '';
  document.getElementById('envVersion').value = '';
  document.getElementById('envRepo').value = '';
  document.getElementById('attemptsList').innerHTML = '';
  document.getElementById('redactionPreviewSection').style.display = 'none';
  document.getElementById('triageResults').style.display = 'none';
  document.getElementById('analysisContent').innerHTML = '';
  document.getElementById('similarList').innerHTML = '';
  document.getElementById('suggestExperimentBtn').style.display = 'none';
  document.getElementById('experimentSuggestion').style.display = 'none';
  resetTriageWizard();
  pendingAttempts = [];
  attemptCount = 0;
}

// ==================== ISSUES ====================

async function loadIssues() {
  const container = document.getElementById('issuesListInline');
  try {
    const res = await fetch('/api/issues');
    const data = await res.json();
    if (!data.issues || data.issues.length === 0) {
      container.innerHTML = '<div class="empty-state">No issues yet. Issues are automatically created when cases share the same stack trace signature.</div>';
      return;
    }
    container.innerHTML = data.issues.map(issue => `
      <div class="issue-card" onclick="loadIssueDetail('${issue.id}')">
        <div class="issue-card-header">
          <h4>${escapeHtml(issue.title || 'Untitled Issue')}</h4>
          <span class="issue-count">${issue.case_count} case${issue.case_count > 1 ? 's' : ''}</span>
        </div>
        <div class="issue-meta">
          ${issue.language ? `<span class="case-language">${issue.language}</span>` : ''}
          ${issue.category ? `<span class="case-category">${issue.category}</span>` : ''}
          <span>First: ${new Date(issue.first_seen).toLocaleDateString()}</span>
          <span>Last: ${new Date(issue.last_seen).toLocaleDateString()}</span>
        </div>
        <div class="issue-signature">sig: ${issue.signature}</div>
      </div>
    `).join('');
  } catch {
    container.innerHTML = '<p class="error-text">Failed to load issues</p>';
  }
}

window.loadIssueDetail = async function(issueId) {
  try {
    const res = await fetch(`/api/issues/${issueId}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    const issue = data.issue;
    const cases = data.cases || [];
    const pastFixes = data.pastFixes || [];

    const container = document.getElementById('issuesListInline');
    container.innerHTML = `
      <div style="margin-bottom:16px;">
        <button class="btn btn-ghost btn-sm" onclick="loadIssues()">&larr; Back to Issues</button>
      </div>
      <div class="issue-card" style="cursor:default;">
        <div class="issue-card-header">
          <h4>${escapeHtml(issue.title || 'Untitled Issue')}</h4>
          <span class="issue-count">${issue.case_count} case${issue.case_count > 1 ? 's' : ''}</span>
        </div>
        <div class="issue-meta">
          ${issue.language ? `<span class="case-language">${issue.language}</span>` : ''}
          <span>First seen: ${new Date(issue.first_seen).toLocaleDateString()}</span>
          <span>Last seen: ${new Date(issue.last_seen).toLocaleDateString()}</span>
        </div>
        <div class="issue-signature">sig: ${issue.signature}</div>
      </div>
      ${pastFixes.length > 0 ? `
        <h4 style="margin-top:20px; margin-bottom:12px; font-size:1.1rem; color:var(--vault-green);">What Fixed It Last Time</h4>
        <div class="past-fixes">
          ${pastFixes.map(f => `
            <div class="past-fix-card">
              <div class="past-fix-tried">${escapeHtml(f.whatITried)}</div>
              <div class="past-fix-result">${escapeHtml(f.result)}</div>
              <div class="past-fix-meta">From: ${escapeHtml(f.caseTitle || 'Untitled')} &middot; ${new Date(f.date).toLocaleDateString()}</div>
            </div>
          `).join('')}
        </div>
      ` : ''}
      <h4 style="margin-top:20px; margin-bottom:12px; font-size:1.1rem;">Linked Cases</h4>
      <div class="cases-list">
        ${cases.length === 0 ? '<p class="empty-state-simple">No cases linked</p>' : cases.map(c => `
          <div class="case-card">
            <div class="case-card-header">
              <h4>${escapeHtml(c.title || 'Untitled')}</h4>
              ${c.severity ? `<span class="severity-badge severity-${c.severity}">${c.severity}</span>` : ''}
            </div>
            <p class="case-preview">${escapeHtml((c.sanitized_text || '').substring(0, 150))}</p>
            <div class="case-card-footer">
              <span class="case-date">${new Date(c.created_at).toLocaleDateString()}</span>
              <button class="btn btn-ghost btn-sm" onclick="loadCaseIntoForm('${c.id}')">Open</button>
            </div>
          </div>
        `).join('')}
      </div>
    `;
  } catch (err) {
    showNotification('Failed to load issue: ' + err.message, 'error');
  }
};

// ==================== INSIGHTS ====================

async function loadInsights() {
  const statsContainer = document.getElementById('insightsStats');
  const sevContainer = document.getElementById('severityChart');
  const issuesContainer = document.getElementById('topIssuesChart');

  statsContainer.innerHTML = skeletonHTML();
  sevContainer.innerHTML = skeletonHTML();
  issuesContainer.innerHTML = skeletonHTML();

  try {
    const res = await fetch('/api/insights/dashboard');
    const data = await res.json();
    if (!res.ok) throw new Error(data.error);

    // Stat cards
    statsContainer.innerHTML = `
      <div class="stat-card">
        <div class="stat-value accent">${data.totalCases || 0}</div>
        <div class="stat-label">Total Cases</div>
      </div>
      <div class="stat-card">
        <div class="stat-value vault-red">${data.secretsCaught || 0}</div>
        <div class="stat-label">Secrets Caught</div>
      </div>
      <div class="stat-card">
        <div class="stat-value vault-gold">${data.totalIssues || 0}</div>
        <div class="stat-label">Unique Issues</div>
      </div>
      <div class="stat-card">
        <div class="stat-value vault-green">${data.resolvedCases || 0}</div>
        <div class="stat-label">Resolved</div>
      </div>
    `;

    // Severity donut chart
    const sev = data.severityBreakdown || {};
    const total = Object.values(sev).reduce((a, b) => a + b, 0) || 1;
    if (Object.keys(sev).length === 0) {
      sevContainer.innerHTML = '<p class="empty-state-simple">No severity data yet</p>';
    } else {
      const sevColors = { critical: 'var(--sev-critical)', high: 'var(--sev-high)', medium: 'var(--sev-medium)', low: 'var(--sev-low)' };
      const sevColorHex = { critical: '#d44840', high: '#b87a2b', medium: '#7a746c', low: '#504a44' };
      const radius = 60;
      const circumference = 2 * Math.PI * radius;
      let cumulativeOffset = 0;
      const segments = Object.entries(sev).map(([level, count]) => {
        const pct = count / total;
        const dash = pct * circumference;
        const offset = cumulativeOffset;
        cumulativeOffset += dash;
        return `<circle class="donut-segment" cx="80" cy="80" r="${radius}" fill="none"
          stroke="${sevColorHex[level] || '#5c5650'}" stroke-width="16"
          stroke-dasharray="${dash} ${circumference - dash}"
          stroke-dashoffset="-${offset}" stroke-linecap="butt"/>`;
      }).join('');
      const legend = Object.entries(sev).map(([level, count]) => `
        <div class="donut-legend-item">
          <div class="donut-legend-dot" style="background:${sevColorHex[level] || '#5c5650'}"></div>
          <span class="donut-legend-label">${level}</span>
          <span class="donut-legend-value">${count}</span>
        </div>
      `).join('');
      sevContainer.innerHTML = `
        <div class="donut-chart-container">
          <div class="donut-chart">
            <svg width="160" height="160" viewBox="0 0 160 160">
              <circle cx="80" cy="80" r="${radius}" fill="none" stroke="var(--border)" stroke-width="16"/>
              ${segments}
            </svg>
            <div class="donut-center">
              <div class="donut-center-value">${total}</div>
              <div class="donut-center-label">Cases</div>
            </div>
          </div>
          <div class="donut-legend">${legend}</div>
        </div>
      `;
    }

    // Top issues — horizontal bar chart
    const topIssues = data.topIssues || [];
    if (topIssues.length === 0) {
      issuesContainer.innerHTML = '<p class="empty-state-simple">No issues yet</p>';
    } else {
      const maxCount = Math.max(...topIssues.slice(0, 5).map(i => i.case_count));
      issuesContainer.innerHTML = `<div class="hbar-chart">${topIssues.slice(0, 5).map((i, idx) => {
        const pct = maxCount > 0 ? (i.case_count / maxCount * 100).toFixed(0) : 0;
        const barColors = ['var(--sev-critical)', 'var(--sev-high)', 'var(--accent)', 'var(--sev-medium)', 'var(--sev-low)'];
        return `
          <div class="hbar-row" style="cursor:pointer;" onclick="switchView('cases');showIssuesMode();loadIssueDetail('${i.id}')">
            <span class="hbar-label" title="${escapeHtml(i.title || i.signature)}">${escapeHtml((i.title || i.signature).substring(0, 20))}</span>
            <div class="hbar-track"><div class="hbar-fill" style="width:${pct}%;background:${barColors[idx] || 'var(--accent)'}"></div></div>
            <span class="hbar-value">${i.case_count}</span>
          </div>`;
      }).join('')}</div>`;
    }
  } catch (err) {
    statsContainer.innerHTML = `<p class="error-text">Failed to load insights</p>`;
    sevContainer.innerHTML = '';
    issuesContainer.innerHTML = '';
  }
}

document.getElementById('refreshInsightsBtn').addEventListener('click', loadInsights);

// ==================== COACH (DEBUG ADVISOR) ====================

(function initCoachPanel() {
  const panel = document.getElementById('coachPanel');
  const toggle = document.getElementById('coachToggle');
  const closeBtn = document.getElementById('coachClose');
  const messagesEl = document.getElementById('coachMessages');
  const input = document.getElementById('coachInput');
  const sendBtn = document.getElementById('coachSendBtn');
  if (!panel || !toggle) return;

  let coachMessages = [];
  let coachOpen = false;
  let firstOpen = true;

  function togglePanel() {
    coachOpen = !coachOpen;
    panel.classList.toggle('open', coachOpen);
    toggle.classList.toggle('active', coachOpen);
    if (coachOpen && firstOpen) {
      firstOpen = false;
      messagesEl.innerHTML = `<div class="coach-welcome">
        I'm your debug advisor. I can help with stack trace analysis, debugging strategies, root cause analysis, and best practices.<br><br>
        What are you working on?
      </div>`;
    }
    if (coachOpen) input.focus();
  }

  toggle.addEventListener('click', togglePanel);
  closeBtn.addEventListener('click', togglePanel);

  function appendBubble(role, content, streaming) {
    const welcome = messagesEl.querySelector('.coach-welcome');
    if (welcome) welcome.remove();

    const bubble = document.createElement('div');
    bubble.className = `coach-bubble coach-${role}`;
    if (!streaming) bubble.textContent = content;
    messagesEl.appendChild(bubble);
    messagesEl.scrollTop = messagesEl.scrollHeight;

    if (streaming) {
      const cursor = document.createElement('span');
      cursor.className = 'stream-cursor';
      bubble.appendChild(cursor);
      return {
        append(token) { bubble.insertBefore(document.createTextNode(token), cursor); messagesEl.scrollTop = messagesEl.scrollHeight; },
        finalize() { cursor.remove(); }
      };
    }
    return null;
  }

  async function sendCoachMessage() {
    const text = input.value.trim();
    if (!text) return;
    input.value = '';

    coachMessages.push({ role: 'user', content: text });
    appendBubble('user', text);

    const streamCtrl = appendBubble('assistant', '', true);
    let fullResponse = '';

    fetchStream('/api/stream/coach', { messages: coachMessages }, {
      onToken(token) { fullResponse += token; streamCtrl.append(token); },
      onParsed() { streamCtrl.finalize(); coachMessages.push({ role: 'assistant', content: fullResponse }); },
      onDone() {
        if (fullResponse) {
          streamCtrl.finalize();
          if (!coachMessages.find(m => m.role === 'assistant' && m.content === fullResponse)) {
            coachMessages.push({ role: 'assistant', content: fullResponse });
          }
        }
      },
      onError() { streamCtrl.finalize(); appendBubble('assistant', 'Sorry, something went wrong.'); },
    });
  }

  sendBtn.addEventListener('click', sendCoachMessage);
  input.addEventListener('keypress', (e) => { if (e.key === 'Enter') sendCoachMessage(); });
})();

// ==================== DIFF VIEW ====================

async function loadDiffCaseSelects() {
  try {
    const res = await fetch('/api/cases');
    const data = await res.json();
    const cases = data.cases || [];
    const optionsHtml = '<option value="">Load from case...</option>' +
      cases.map(c => `<option value="${c.id}">${escapeHtml((c.title || 'Untitled').substring(0, 40))} (${new Date(c.created_at).toLocaleDateString()})</option>`).join('');
    document.getElementById('diffLeftCase').innerHTML = optionsHtml;
    document.getElementById('diffRightCase').innerHTML = optionsHtml;
  } catch {}
}

document.getElementById('diffLeftCase').addEventListener('change', async (e) => {
  if (!e.target.value) return;
  try {
    const res = await fetch(`/api/cases/${e.target.value}`);
    const data = await res.json();
    document.getElementById('diffLeft').value = data.case.sanitized_text || '';
  } catch {}
});

document.getElementById('diffRightCase').addEventListener('change', async (e) => {
  if (!e.target.value) return;
  try {
    const res = await fetch(`/api/cases/${e.target.value}`);
    const data = await res.json();
    document.getElementById('diffRight').value = data.case.sanitized_text || '';
  } catch {}
});

document.getElementById('diffCompareBtn').addEventListener('click', () => {
  const left = document.getElementById('diffLeft').value;
  const right = document.getElementById('diffRight').value;
  if (!left && !right) { showNotification('Paste text in both panes', 'error'); return; }
  const result = computeLineDiff(left.split('\n'), right.split('\n'));
  renderDiff(result);
});

function computeLineDiff(a, b) {
  const m = a.length, n = b.length;
  // LCS table
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = a[i - 1] === b[j - 1] ? dp[i - 1][j - 1] + 1 : Math.max(dp[i - 1][j], dp[i][j - 1]);
    }
  }
  // Backtrack
  const result = [];
  let i = m, j = n;
  while (i > 0 || j > 0) {
    if (i > 0 && j > 0 && a[i - 1] === b[j - 1]) {
      result.unshift({ type: 'same', text: a[i - 1] });
      i--; j--;
    } else if (j > 0 && (i === 0 || dp[i][j - 1] >= dp[i - 1][j])) {
      result.unshift({ type: 'added', text: b[j - 1] });
      j--;
    } else {
      result.unshift({ type: 'removed', text: a[i - 1] });
      i--;
    }
  }
  return result;
}

function renderDiff(diffResult) {
  const output = document.getElementById('diffOutput');
  output.style.display = 'block';

  const stats = { added: 0, removed: 0, same: 0 };
  diffResult.forEach(d => stats[d.type]++);

  output.innerHTML = `
    <div class="diff-stats">
      <span class="diff-stat-added">+${stats.added} added</span>
      <span class="diff-stat-removed">-${stats.removed} removed</span>
      <span class="diff-stat-same">${stats.same} unchanged</span>
    </div>
    <div class="diff-lines">${diffResult.map((d, i) => {
      const prefix = d.type === 'added' ? '+' : d.type === 'removed' ? '-' : ' ';
      return `<div class="diff-line diff-${d.type}"><span class="diff-ln">${i + 1}</span><span class="diff-prefix">${prefix}</span><span class="diff-text">${escapeHtml(d.text)}</span></div>`;
    }).join('')}</div>
  `;
}

// ==================== PLAYBOOKS ====================

const PLAYBOOKS = [
  {
    id: '502', title: '502 Bad Gateway', icon: 'globe',
    steps: [
      { text: 'Check if upstream service is running', detail: 'curl -I http://upstream:port/health' },
      { text: 'Check load balancer health checks', detail: 'Review LB target group health status' },
      { text: 'Check DNS resolution', detail: 'nslookup / dig for upstream hostname' },
      { text: 'Check connection timeouts', detail: 'Review proxy_read_timeout / proxy_connect_timeout settings' },
      { text: 'Check for recent deployments', detail: 'Did a deploy happen right before the 502s started?' },
      { text: 'Check resource limits', detail: 'OOM kills, CPU throttling, connection pool exhaustion' },
    ]
  },
  {
    id: 'cors', title: 'CORS Errors', icon: 'shield',
    steps: [
      { text: 'Check Access-Control-Allow-Origin header', detail: 'Must match the requesting origin exactly, or use *' },
      { text: 'Check preflight (OPTIONS) response', detail: 'Server must respond to OPTIONS with correct CORS headers' },
      { text: 'Verify allowed methods', detail: 'Access-Control-Allow-Methods must include the HTTP method used' },
      { text: 'Check custom headers', detail: 'Access-Control-Allow-Headers must list any non-simple headers' },
      { text: 'Credentials mode', detail: 'If using cookies, credentials: include + cannot use * for origin' },
    ]
  },
  {
    id: 'auth', title: 'Auth 401/403', icon: 'lock',
    steps: [
      { text: 'Check token expiration', detail: 'Decode JWT and check exp claim vs current time' },
      { text: 'Verify token signature', detail: 'Ensure the signing key/secret matches between issuer and verifier' },
      { text: 'Check required scopes/permissions', detail: 'Compare token scopes with endpoint requirements' },
      { text: 'Verify API key or session', detail: 'Is the auth header being sent? Check for typos in key.' },
      { text: 'Check RBAC / role assignment', detail: 'Does the user have the correct role for this resource?' },
    ]
  },
  {
    id: 'memory', title: 'Memory Leak', icon: 'zap',
    steps: [
      { text: 'Take heap snapshot', detail: 'Node: --inspect + Chrome DevTools. Java: jmap -dump:format=b,file=heap.hprof PID' },
      { text: 'Check GC logs', detail: 'Look for increasing old gen usage, frequent full GC' },
      { text: 'Review connection pools', detail: 'Unclosed DB/HTTP connections accumulate memory' },
      { text: 'Check event listeners', detail: 'Unremoved listeners on long-lived objects = leak' },
      { text: 'Check caches without TTL', detail: 'Unbounded caches grow forever' },
      { text: 'Compare memory over time', detail: 'Is RSS/heap growing linearly? Stepwise? After specific operations?' },
    ]
  },
  {
    id: 'flaky', title: 'Flaky Tests', icon: 'refresh',
    steps: [
      { text: 'Check for timing dependencies', detail: 'setTimeout, sleep, Date.now() in assertions' },
      { text: 'Check shared state between tests', detail: 'Global variables, DB state not cleaned up between runs' },
      { text: 'Check external dependencies', detail: 'Network calls, file system, external services' },
      { text: 'Run in isolation', detail: 'Does the test pass when run alone but fail in suite?' },
      { text: 'Check for race conditions', detail: 'Async operations completing in different order' },
    ]
  },
  {
    id: 'deps', title: 'Dependency Mismatch', icon: 'package',
    steps: [
      { text: 'Check lockfile', detail: 'Is package-lock.json / yarn.lock committed and up to date?' },
      { text: 'Check peer dependency warnings', detail: 'npm ls --all for unmet peer deps' },
      { text: 'Compare local vs CI versions', detail: 'node -v, npm -v, check .nvmrc / .node-version' },
      { text: 'Check for duplicate packages', detail: 'npm ls <package> — multiple versions installed?' },
      { text: 'Clean install', detail: 'rm -rf node_modules && npm ci (not npm install)' },
    ]
  },
  {
    id: 'dns-tls', title: 'DNS / TLS', icon: 'key',
    steps: [
      { text: 'Check certificate expiration', detail: 'openssl s_client -connect host:443 | openssl x509 -noout -dates' },
      { text: 'Verify certificate chain', detail: 'Is the intermediate CA cert included?' },
      { text: 'Check DNS propagation', detail: 'dig @8.8.8.8 domain.com vs dig @1.1.1.1 domain.com' },
      { text: 'Check TTL values', detail: 'Long TTL = slow propagation after DNS change' },
      { text: 'Verify HSTS headers', detail: 'Strict-Transport-Security header present and correct?' },
      { text: 'Test with curl -v', detail: 'Verbose output shows TLS handshake details and cert info' },
    ]
  },
];

document.getElementById('playbookBtn').addEventListener('click', () => {
  const overlay = document.getElementById('playbookOverlay');
  overlay.style.display = 'flex';
  renderPlaybookLibrary();
});

document.getElementById('playbookModalClose').addEventListener('click', () => {
  document.getElementById('playbookOverlay').style.display = 'none';
});

document.getElementById('playbookOverlay').addEventListener('click', (e) => {
  if (e.target === document.getElementById('playbookOverlay')) {
    document.getElementById('playbookOverlay').style.display = 'none';
  }
});

function renderPlaybookLibrary() {
  const content = document.getElementById('playbookContent');
  document.getElementById('playbookModalTitle').textContent = 'Debugging Playbooks';
  content.innerHTML = `
    <div class="playbook-grid">
      ${PLAYBOOKS.map(pb => `
        <div class="playbook-card" onclick="openPlaybook('${pb.id}')">
          <div class="playbook-card-title">${escapeHtml(pb.title)}</div>
          <div class="playbook-card-steps">${pb.steps.length} steps</div>
        </div>
      `).join('')}
    </div>
  `;
}

window.openPlaybook = function(id) {
  const pb = PLAYBOOKS.find(p => p.id === id);
  if (!pb) return;
  const storageKey = `playbook_${id}_${currentCaseId || 'global'}`;
  let checked = {};
  try { checked = JSON.parse(localStorage.getItem(storageKey) || '{}'); } catch {}

  document.getElementById('playbookModalTitle').textContent = pb.title;
  const content = document.getElementById('playbookContent');
  const completedCount = Object.values(checked).filter(Boolean).length;

  content.innerHTML = `
    <div class="playbook-progress">
      <div class="playbook-progress-bar">
        <div class="playbook-progress-fill" style="width:${pb.steps.length > 0 ? (completedCount / pb.steps.length * 100) : 0}%"></div>
      </div>
      <span class="playbook-progress-text">${completedCount}/${pb.steps.length}</span>
    </div>
    <div class="playbook-checklist">
      ${pb.steps.map((step, i) => `
        <label class="check-item ${checked[i] ? 'check-done' : ''}">
          <input type="checkbox" ${checked[i] ? 'checked' : ''} data-idx="${i}">
          <div class="check-item-content">
            <div class="check-item-text">${escapeHtml(step.text)}</div>
            <div class="check-item-detail">${escapeHtml(step.detail)}</div>
          </div>
        </label>
      `).join('')}
    </div>
    <button class="btn btn-ghost btn-sm" onclick="renderPlaybookLibrary()" style="margin-top:12px;">&larr; All Playbooks</button>
  `;

  content.querySelectorAll('.check-item input').forEach(cb => {
    cb.addEventListener('change', () => {
      const idx = cb.dataset.idx;
      checked[idx] = cb.checked;
      localStorage.setItem(storageKey, JSON.stringify(checked));
      cb.closest('.check-item').classList.toggle('check-done', cb.checked);
      // Update progress
      const newCount = Object.values(checked).filter(Boolean).length;
      const fill = content.querySelector('.playbook-progress-fill');
      const text = content.querySelector('.playbook-progress-text');
      if (fill) fill.style.width = (newCount / pb.steps.length * 100) + '%';
      if (text) text.textContent = `${newCount}/${pb.steps.length}`;
    });
  });
};

// ==================== PROJECT CONTEXTS ====================

document.getElementById('contextBtn').addEventListener('click', () => {
  document.getElementById('contextOverlay').style.display = 'flex';
  loadContexts();
});

document.getElementById('contextModalClose').addEventListener('click', () => {
  document.getElementById('contextOverlay').style.display = 'none';
});

document.getElementById('contextOverlay').addEventListener('click', (e) => {
  if (e.target === document.getElementById('contextOverlay')) {
    document.getElementById('contextOverlay').style.display = 'none';
  }
});

async function loadContexts() {
  const container = document.getElementById('contextList');
  try {
    const res = await fetch('/api/contexts');
    const data = await res.json();
    const contexts = data.contexts || [];
    if (contexts.length === 0) {
      container.innerHTML = '<p class="empty-state-simple" style="margin-bottom:12px;">No context snippets yet. Add one below.</p>';
    } else {
      container.innerHTML = contexts.map(c => `
        <div class="context-card">
          <div class="context-card-header">
            <strong>${escapeHtml(c.label)}</strong>
            <button class="btn btn-ghost btn-sm btn-danger" onclick="deleteContext('${c.id}')">&times;</button>
          </div>
          <p class="context-card-content">${escapeHtml(c.content.substring(0, 200))}${c.content.length > 200 ? '...' : ''}</p>
        </div>
      `).join('');
    }
  } catch {
    container.innerHTML = '<p class="error-text">Failed to load contexts</p>';
  }
}

document.getElementById('contextSaveBtn').addEventListener('click', async () => {
  const label = document.getElementById('contextLabel').value.trim();
  const content = document.getElementById('contextContent').value.trim();
  if (!label || !content) { showNotification('Label and content are required', 'error'); return; }
  try {
    const res = await fetch('/api/contexts', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ label, content })
    });
    if (!res.ok) throw new Error('Failed to save');
    document.getElementById('contextLabel').value = '';
    document.getElementById('contextContent').value = '';
    showNotification('Context saved');
    loadContexts();
  } catch (err) {
    showNotification('Save failed: ' + err.message, 'error');
  }
});

window.deleteContext = async function(id) {
  try {
    await fetch(`/api/contexts/${id}`, { method: 'DELETE' });
    loadContexts();
    showNotification('Context removed');
  } catch {
    showNotification('Delete failed', 'error');
  }
};

// ==================== DEMO CASE ====================

document.getElementById('loadDemoBtn').addEventListener('click', () => {
  currentCaseId = null;
  pendingAttempts = [];
  document.getElementById('attemptsList').innerHTML = '';
  document.getElementById('caseTitle').value = 'OOM crash during v2.3.1 deploy';
  document.getElementById('caseCategory').value = 'memory';
  document.getElementById('envOS').value = 'Kubernetes / JVM 17';
  document.getElementById('envVersion').value = 'v2.3.1';
  document.getElementById('envRepo').value = 'payment-api/main';
  document.getElementById('caseRawInput').value = `2024-01-15T14:30:00.000Z INFO [deployer] Starting rolling deploy payment-api v2.3.1
2024-01-15T14:30:02.000Z INFO [k8s] Pod payment-api-7b9f4 starting with image payment-api:v2.3.1
2024-01-15T14:30:05.000Z INFO [k8s] Pod payment-api-7b9f4 ready, passing health checks
2024-01-15T14:30:08.000Z INFO [deployer] Shifting 25% traffic to v2.3.1 pods
2024-01-15T14:30:15.000Z INFO [payment-api-7b9f4] Processing checkout request req_abc123
2024-01-15T14:30:30.000Z WARN [k8s] Pod payment-api-7b9f4 memory usage at 78% (624Mi/800Mi)
2024-01-15T14:30:45.000Z WARN [k8s] Pod payment-api-7b9f4 memory usage at 85% (680Mi/800Mi)
2024-01-15T14:31:00.000Z WARN [k8s] Pod payment-api-7b9f4 memory usage at 92% (736Mi/800Mi)
2024-01-15T14:31:05.000Z ERROR [k8s] Pod payment-api-7b9f4 OOMKilled (exit code 137)
2024-01-15T14:31:05.000Z ERROR [payment-api-7b9f4] java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)
  at com.payment.api.Router.handle(Router.java:234)
2024-01-15T14:31:06.000Z INFO [k8s] Restarting pod payment-api-7b9f4
2024-01-15T14:31:10.000Z WARN [lb] Upstream payment-api-7b9f4 unhealthy, rerouting to payment-api-3c2d1
2024-01-15T14:31:15.000Z INFO [deployer] Shifting 50% traffic to v2.3.1 pods
2024-01-15T14:31:30.000Z WARN [k8s] Pod payment-api-3c2d1 memory usage at 80% (640Mi/800Mi)
2024-01-15T14:31:45.000Z ERROR [k8s] Pod payment-api-3c2d1 OOMKilled (exit code 137)
2024-01-15T14:31:45.000Z ERROR [payment-api-3c2d1] java.lang.OutOfMemoryError: Java heap space
  at com.payment.checkout.CartSerializer.serialize(CartSerializer.java:142)
  at com.payment.checkout.CheckoutHandler.process(CheckoutHandler.java:89)
  at com.payment.api.Router.handle(Router.java:234)
2024-01-15T14:31:50.000Z ERROR [lb] No healthy upstreams for payment-api
2024-01-15T14:31:50.000Z ERROR [gateway] 502 Bad Gateway for /api/v2/checkout - connection timeout after 30s
2024-01-15T14:32:00.000Z WARN [alertmanager] FIRING: PaymentAPIDown severity=critical
2024-01-15T14:36:00.000Z INFO [deployer] Initiating rollback payment-api v2.3.1 -> v2.3.0
2024-01-15T14:38:00.000Z INFO [k8s] Pod payment-api-7b9f4 running v2.3.0, healthy
2024-01-15T14:39:00.000Z INFO [lb] All upstreams healthy
2024-01-15T14:39:00.000Z INFO [alertmanager] RESOLVED: PaymentAPIDown
2024-01-15T14:42:00.000Z INFO [deployer] Rollback complete. payment-api running v2.3.0`;

  // Add demo attempt
  pendingAttempts = [{ whatITried: 'Rolled back to v2.3.0', result: 'Service recovered after rollback' }];
  const attemptsList = document.getElementById('attemptsList');
  attemptsList.innerHTML = '';
  pendingAttempts.forEach(a => appendAttemptCard(a));

  // Trigger redaction preview
  updateRedactionPreview();
  showNotification('Demo case loaded. Click "Save & Analyze" to process.');
});

// ==================== UTILS ====================

function escapeHtml(text) {
  const el = document.createElement('div');
  el.textContent = text;
  return el.innerHTML;
}

// click ripple
document.addEventListener('click', (e) => {
  const btn = e.target.closest('.btn, .toolbar-btn');
  if (!btn) return;
  const rect = btn.getBoundingClientRect();
  const ripple = document.createElement('span');
  ripple.className = 'ink-ripple';
  const size = Math.max(rect.width, rect.height) * 2;
  ripple.style.width = size + 'px';
  ripple.style.height = size + 'px';
  ripple.style.left = (e.clientX - rect.left - size / 2) + 'px';
  ripple.style.top = (e.clientY - rect.top - size / 2) + 'px';
  btn.appendChild(ripple);
  ripple.addEventListener('animationend', () => ripple.remove());
});

// ==================== FILE UPLOAD ====================

const MAX_FILE_SIZE = 2 * 1024 * 1024; // 2 MB

document.getElementById('attachFileBtn').addEventListener('click', () => {
  document.getElementById('logFileInput').click();
});

document.getElementById('logFileInput').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  const status = document.getElementById('fileUploadStatus');
  if (!file) return;

  if (file.size > MAX_FILE_SIZE) {
    status.textContent = 'Too large';
    status.className = 'attach-file-name error';
    showNotification(`File too large (${(file.size / 1024 / 1024).toFixed(1)} MB). Max 2 MB.`, 'error');
    e.target.value = '';
    return;
  }

  try {
    const text = await file.text();
    const textarea = document.getElementById('caseRawInput');
    textarea.value = text;
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
    status.textContent = file.name;
    status.className = 'attach-file-name success';
    updateRedactionPreview();
  } catch (err) {
    status.textContent = 'Failed';
    status.className = 'attach-file-name error';
  }
  e.target.value = '';
});

// ==================== DETAILS TOGGLE (Progressive Disclosure) ====================

document.getElementById('detailsToggleBtn').addEventListener('click', () => {
  const body = document.getElementById('detailsBody');
  const btn = document.getElementById('detailsToggleBtn');
  body.classList.toggle('open');
  btn.classList.toggle('open');
});

// ==================== CASES VIEW MODE TOGGLE (By Case / By Issue) ====================

function showCasesMode() {
  document.getElementById('casesList').style.display = '';
  document.getElementById('issuesListInline').style.display = 'none';
  const fb = document.getElementById('casesView').querySelector('.filter-bar');
  if (fb) fb.style.display = '';
  document.querySelectorAll('.view-mode-btn').forEach(b => b.classList.remove('active'));
  document.querySelector('.view-mode-btn[data-mode="cases"]').classList.add('active');
}

function showIssuesMode() {
  document.getElementById('casesList').style.display = 'none';
  document.getElementById('issuesListInline').style.display = '';
  const fb = document.getElementById('casesView').querySelector('.filter-bar');
  if (fb) fb.style.display = 'none';
  document.querySelectorAll('.view-mode-btn').forEach(b => b.classList.remove('active'));
  document.querySelector('.view-mode-btn[data-mode="issues"]').classList.add('active');
  loadIssues();
}
window.showIssuesMode = showIssuesMode;

document.querySelectorAll('.view-mode-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    if (btn.dataset.mode === 'cases') showCasesMode();
    else showIssuesMode();
  });
});

// ==================== INLINE DIFF PANEL TOGGLE ====================

document.getElementById('diffToggleBtn').addEventListener('click', () => {
  const panel = document.getElementById('diffPanelInline');
  const isOpen = panel.style.display !== 'none';
  panel.style.display = isOpen ? 'none' : 'block';
  if (!isOpen) loadDiffCaseSelects();
});

document.getElementById('diffPanelClose').addEventListener('click', () => {
  document.getElementById('diffPanelInline').style.display = 'none';
});

