/* ═══════════════════════════════════════════════════════════
   CyberShield AI — Client-Side Logic
   ═══════════════════════════════════════════════════════════ */

// ── Fade-in Observer ─────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  const obs = new IntersectionObserver((entries) => {
    entries.forEach(e => { if (e.isIntersecting) { e.target.classList.add('visible'); obs.unobserve(e.target); } });
  }, { threshold: 0.1 });
  document.querySelectorAll('.fade-in').forEach(el => obs.observe(el));

  // Count-up stats
  document.querySelectorAll('[data-count]').forEach(el => {
    const target = parseInt(el.dataset.count);
    const suffix = el.dataset.suffix || '';
    let current = 0;
    const step = Math.ceil(target / 60);
    const timer = setInterval(() => {
      current += step;
      if (current >= target) { current = target; clearInterval(timer); }
      el.textContent = current.toLocaleString() + suffix;
    }, 25);
  });
});

// ── URL Scanner ──────────────────────────────────────────
let lastScanResult = null;

async function pasteUrl() {
  try {
    const text = await navigator.clipboard.readText();
    document.getElementById('url-input').value = text;
  } catch { alert('Clipboard access denied. Please paste manually.'); }
}

async function scanUrl() {
  const url = document.getElementById('url-input').value.trim();
  if (!url) { alert('Please enter a URL to scan.'); return; }

  const overlay = document.getElementById('loading-overlay');
  const resultsPanel = document.getElementById('results-panel');
  overlay.classList.add('active');
  resultsPanel.classList.remove('visible');

  try {
    const resp = await fetch('/scan-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url })
    });
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    lastScanResult = data;
    displayUrlResults(data);
  } catch (err) {
    alert('Scan failed: ' + err.message);
  } finally {
    overlay.classList.remove('active');
  }
}

function displayUrlResults(d) {
  const panel = document.getElementById('results-panel');

  // Verdict badge
  const verdictEl = document.getElementById('verdict-badge');
  verdictEl.textContent = d.verdict;
  verdictEl.className = 'verdict-badge';
  if (d.risk_score <= 20) verdictEl.classList.add('verdict-safe');
  else if (d.risk_score <= 40) verdictEl.classList.add('verdict-low');
  else if (d.risk_score <= 60) verdictEl.classList.add('verdict-suspicious');
  else if (d.risk_score <= 80) verdictEl.classList.add('verdict-high');
  else verdictEl.classList.add('verdict-malicious');

  // Risk meter
  const meter = document.getElementById('risk-meter');
  const meterVal = document.getElementById('meter-value');
  const score = d.risk_score;
  let meterColor;
  if (score <= 20) meterColor = '#00e676';
  else if (score <= 40) meterColor = '#ffe040';
  else if (score <= 60) meterColor = '#ff9100';
  else if (score <= 80) meterColor = '#ff3b5c';
  else meterColor = '#ff1428';

  setTimeout(() => {
    meter.style.background = `conic-gradient(${meterColor} ${score * 3.6}deg, rgba(255,255,255,0.05) 0deg)`;
    meterVal.textContent = score + '%';
    meterVal.style.color = meterColor;
  }, 100);

  // Details
  document.getElementById('detail-confidence').textContent = d.confidence + '%';
  document.getElementById('detail-domain').textContent = d.domain || 'N/A';
  document.getElementById('detail-age').textContent = d.domain_age_days != null ? d.domain_age_days + ' days' : 'Unknown';
  document.getElementById('detail-dns').textContent = d.dns_resolves ? 'Resolves ✅' : 'Failed ❌';
  document.getElementById('detail-dns').style.color = d.dns_resolves ? '#00e676' : '#ff3b5c';
  document.getElementById('detail-ssl').textContent = d.ssl_valid ? 'Valid ✅' : 'Invalid ❌';
  document.getElementById('detail-ssl').style.color = d.ssl_valid ? '#00e676' : '#ff3b5c';
  document.getElementById('detail-https').textContent = d.is_https ? 'Yes ✅' : 'No ❌';

  // Findings
  const findingsList = document.getElementById('findings-list');
  findingsList.innerHTML = '';
  d.findings.forEach(f => {
    const li = document.createElement('li');
    li.textContent = f;
    findingsList.appendChild(li);
  });

  // Recommendation
  document.getElementById('recommendation-text').textContent = d.recommendation;

  panel.classList.add('visible');
}

async function downloadReport() {
  if (!lastScanResult) { alert('No scan results to download.'); return; }
  try {
    const resp = await fetch('/report/url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(lastScanResult)
    });
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'CyberShield_Report.pdf';
    a.click();
    URL.revokeObjectURL(url);
  } catch (err) { alert('Report generation failed: ' + err.message); }
}

// ── URL History ──────────────────────────────────────────
let historyVisible = false;

async function toggleHistory() {
  const panel = document.getElementById('history-panel');
  historyVisible = !historyVisible;
  if (historyVisible) {
    try {
      const resp = await fetch('/history/url');
      const data = await resp.json();
      const list = document.getElementById('history-list');
      list.innerHTML = '';
      if (!data.length) {
        list.innerHTML = '<p style="color:var(--text-dim);text-align:center;padding:20px;">No scan history yet.</p>';
      } else {
        data.forEach(item => {
          const div = document.createElement('div');
          div.className = 'history-item';
          let badgeClass = '';
          if (item.risk_score <= 20) badgeClass = 'background:rgba(0,230,118,0.15);color:#00e676;';
          else if (item.risk_score <= 40) badgeClass = 'background:rgba(255,224,64,0.15);color:#ffe040;';
          else if (item.risk_score <= 60) badgeClass = 'background:rgba(255,145,0,0.15);color:#ff9100;';
          else if (item.risk_score <= 80) badgeClass = 'background:rgba(255,59,92,0.15);color:#ff3b5c;';
          else badgeClass = 'background:rgba(255,20,40,0.2);color:#ff1428;';
          div.innerHTML = `
            <span class="url">${item.url || ''}</span>
            <span class="badge" style="${badgeClass}">${item.verdict || ''}</span>
            <span class="meta">${item.risk_score}% · ${new Date(item.timestamp).toLocaleString()}</span>
          `;
          list.appendChild(div);
        });
      }
      panel.classList.add('visible');
    } catch (e) { console.error(e); }
  } else {
    panel.classList.remove('visible');
  }
}

// ── Email Scanner ────────────────────────────────────────
async function scanEmail() {
  const email = document.getElementById('email-input').value.trim();
  if (!email) { alert('Please enter an email address.'); return; }

  const overlay = document.getElementById('loading-overlay');
  const resultsPanel = document.getElementById('email-results');
  overlay.classList.add('active');
  resultsPanel.classList.remove('visible');

  try {
    const resp = await fetch('/scan-email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email })
    });
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    displayEmailResults(data);
  } catch (err) {
    alert('Scan failed: ' + err.message);
  } finally {
    overlay.classList.remove('active');
  }
}

function displayEmailResults(d) {
  const panel = document.getElementById('email-results');
  const statusEl = document.getElementById('email-status');
  statusEl.textContent = d.status;
  statusEl.className = 'email-status ' + (d.status === 'Trusted' ? 'email-trusted' : 'email-suspicious');

  document.getElementById('email-domain').textContent = d.domain || 'N/A';
  document.getElementById('email-mx').textContent = d.mx_exists ? 'Found ✅' : 'Not Found ❌';
  document.getElementById('email-mx').style.color = d.mx_exists ? '#00e676' : '#ff3b5c';
  document.getElementById('email-dns').textContent = d.domain_exists ? 'Resolves ✅' : 'Failed ❌';
  document.getElementById('email-dns').style.color = d.domain_exists ? '#00e676' : '#ff3b5c';

  const findingsList = document.getElementById('email-findings');
  findingsList.innerHTML = '';
  (d.findings || []).forEach(f => {
    const li = document.createElement('li');
    li.textContent = f;
    findingsList.appendChild(li);
  });

  document.getElementById('email-recommendation').textContent = d.recommendation || '';
  panel.classList.add('visible');
}

// ── AI Chat ──────────────────────────────────────────────
async function sendChat() {
  const input = document.getElementById('chat-input');
  const msg = input.value.trim();
  if (!msg) return;
  input.value = '';

  const messages = document.getElementById('chat-messages');
  appendBubble(messages, msg, 'user');

  // Typing indicator
  const typingDiv = document.createElement('div');
  typingDiv.className = 'chat-bubble assistant';
  typingDiv.id = 'typing-indicator';
  typingDiv.innerHTML = '<em style="color:var(--text-dim)">CyberShield AI is thinking...</em>';
  messages.appendChild(typingDiv);
  messages.scrollTop = messages.scrollHeight;

  try {
    const resp = await fetch('/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message: msg })
    });
    const data = await resp.json();
    const typing = document.getElementById('typing-indicator');
    if (typing) typing.remove();
    appendBubble(messages, data.reply || data.error || 'No response.', 'assistant');
  } catch (err) {
    const typing = document.getElementById('typing-indicator');
    if (typing) typing.remove();
    appendBubble(messages, '⚠️ Connection error: ' + err.message, 'assistant');
  }
}

function appendBubble(container, text, role) {
  const div = document.createElement('div');
  div.className = `chat-bubble ${role}`;
  div.innerHTML = `${formatChat(text)}<span class="time">${new Date().toLocaleTimeString()}</span>`;
  container.appendChild(div);
  container.scrollTop = container.scrollHeight;
}

function formatChat(text) {
  return text
    .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
    .replace(/\n- /g, '<br>• ')
    .replace(/\n\d+\.\s/g, (m) => '<br>' + m.trim() + ' ')
    .replace(/\n/g, '<br>');
}

function handleChatKey(e) {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendChat(); }
}

async function loadChatHistory() {
  try {
    const resp = await fetch('/history/chat');
    const data = await resp.json();
    const messages = document.getElementById('chat-messages');
    if (messages && data.length) {
      data.forEach(m => appendBubble(messages, m.content, m.role));
    }
  } catch (e) { console.log('No chat history loaded.'); }
}

// ── Training Quiz ────────────────────────────────────────
let quizScore = 0;
let quizTotal = 0;
let quizAnswered = {};

function answerQuiz(btn, questionId, isCorrect) {
  if (quizAnswered[questionId]) return;
  quizAnswered[questionId] = true;
  quizTotal++;
  if (isCorrect) quizScore++;

  btn.classList.add(isCorrect ? 'correct' : 'wrong');

  // Highlight correct
  const parent = btn.closest('.quiz-card');
  parent.querySelectorAll('.quiz-option').forEach(opt => {
    opt.style.pointerEvents = 'none';
    if (opt.dataset.correct === 'true') opt.classList.add('correct');
  });

  const result = parent.querySelector('.quiz-result');
  if (result) {
    result.style.display = 'block';
    result.textContent = isCorrect ? '✅ Correct!' : '❌ Incorrect. See the highlighted answer.';
    result.style.color = isCorrect ? '#00e676' : '#ff3b5c';
  }

  updateProgress();
}

function updateProgress() {
  const total = Object.keys(quizAnswered).length;
  const maxQ = document.querySelectorAll('.quiz-card').length || 5;
  const pct = Math.round((total / maxQ) * 100);

  const bar = document.getElementById('progress-fill');
  const label = document.getElementById('progress-label');
  if (bar) bar.style.width = pct + '%';
  if (label) label.textContent = `${total}/${maxQ} completed · Score: ${quizScore}/${quizTotal}`;

  localStorage.setItem('cyberTrainingProgress', JSON.stringify({ answered: quizAnswered, score: quizScore, total: quizTotal }));
}

function loadTrainingProgress() {
  const saved = localStorage.getItem('cyberTrainingProgress');
  if (saved) {
    try {
      const d = JSON.parse(saved);
      quizAnswered = d.answered || {};
      quizScore = d.score || 0;
      quizTotal = d.total || 0;
      updateProgress();
    } catch (e) {}
  }
}

function resetProgress() {
  quizAnswered = {};
  quizScore = 0;
  quizTotal = 0;
  localStorage.removeItem('cyberTrainingProgress');
  document.querySelectorAll('.quiz-option').forEach(opt => {
    opt.classList.remove('correct', 'wrong');
    opt.style.pointerEvents = 'auto';
  });
  document.querySelectorAll('.quiz-result').forEach(r => { r.style.display = 'none'; });
  updateProgress();
}
