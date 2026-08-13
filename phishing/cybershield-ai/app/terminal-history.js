/* ═══════════════════════════════════════════════════════════
   CyberShield AI — Terminal History Panel Logic
   ═══════════════════════════════════════════════════════════ */

let historyData = [];
let currentFilter = 'all';
let expandedEntries = {};

// ── Initialize on page load ──────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadTerminalHistory();
  loadStats();
});

// ── Threat Level Mapper ──────────────────────────────────
function getThreatLevel(score) {
  if (score <= 15) return { label: 'SAFE', cls: 'threat-safe' };
  if (score <= 35) return { label: 'LOW RISK', cls: 'threat-low' };
  if (score <= 60) return { label: 'SUSPICIOUS', cls: 'threat-suspicious' };
  if (score <= 80) return { label: 'DANGEROUS', cls: 'threat-dangerous' };
  return { label: 'CRITICAL', cls: 'threat-critical' };
}

// ── Short Reason Generator ───────────────────────────────
function getShortReason(item) {
  if (item.risk_score <= 15) {
    return 'Trusted domain with valid security indicators.';
  }
  const findings = item.findings || [];
  // Return the most important finding as the reason
  const critical = findings.find(f => f.includes('🚨'));
  const warning = findings.find(f => f.includes('⚠️'));
  if (critical) return critical.replace(/^🚨\s*/, '');
  if (warning) return warning.replace(/^⚠️\s*/, '');
  if (findings.length > 0) return findings[0].replace(/^[^\s]+\s*/, '');
  return item.recommendation || 'Analysis complete.';
}

// ── Load Stats ───────────────────────────────────────────
async function loadStats() {
  try {
    const resp = await fetch('/history/url/stats');
    const stats = await resp.json();
    animateCounter('stat-total', stats.total || 0);
    animateCounter('stat-high-risk', stats.high_risk || 0);
    animateCounter('stat-avg-score', stats.avg_score || 0, true);
  } catch (e) {
    console.error('Stats load error:', e);
  }
}

function animateCounter(elId, target, isDecimal = false) {
  const el = document.getElementById(elId);
  if (!el) return;
  let current = 0;
  const duration = 800;
  const steps = 40;
  const increment = target / steps;
  const interval = duration / steps;

  const timer = setInterval(() => {
    current += increment;
    if (current >= target) {
      current = target;
      clearInterval(timer);
    }
    el.textContent = isDecimal ? current.toFixed(1) : Math.round(current);
  }, interval);
}

// ── Load Terminal History ────────────────────────────────
async function loadTerminalHistory() {
  try {
    const resp = await fetch('/history/url');
    const data = await resp.json();
    historyData = data || [];
    renderTerminalEntries();
  } catch (e) {
    console.error('History load error:', e);
  }
}

// ── Render Entries ───────────────────────────────────────
function renderTerminalEntries(animate = false) {
  const body = document.getElementById('terminal-body');
  const empty = document.getElementById('terminal-empty');
  const searchTerm = (document.getElementById('terminal-search')?.value || '').toLowerCase();

  // Filter data
  let filtered = historyData.filter(item => {
    // Search filter
    if (searchTerm && !(item.url || '').toLowerCase().includes(searchTerm) &&
        !(item.domain || '').toLowerCase().includes(searchTerm)) {
      return false;
    }
    // Category filter
    if (currentFilter === 'all') return true;
    if (currentFilter === 'bookmarked') return item.bookmarked;
    const threat = getThreatLevel(item.risk_score);
    if (currentFilter === 'safe') return item.risk_score <= 35;
    if (currentFilter === 'suspicious') return item.risk_score > 35 && item.risk_score <= 60;
    if (currentFilter === 'dangerous') return item.risk_score > 60;
    return true;
  });

  // Clear existing entries (keep the empty indicator)
  const entries = body.querySelectorAll('.terminal-entry');
  entries.forEach(e => e.remove());

  if (filtered.length === 0) {
    empty.style.display = 'block';
    return;
  }

  empty.style.display = 'none';

  filtered.forEach((item, idx) => {
    const entry = createTerminalEntry(item, idx, animate);
    body.appendChild(entry);
  });

  // Auto-scroll to bottom
  requestAnimationFrame(() => {
    body.scrollTop = body.scrollHeight;
  });
}

// ── Create Single Terminal Entry ─────────────────────────
function createTerminalEntry(item, idx, animate) {
  const threat = getThreatLevel(item.risk_score);
  const reason = getShortReason(item);
  const ts = item.timestamp ? formatTimestamp(item.timestamp) : 'Unknown';
  const scanId = item.scan_id || idx;
  const isExpanded = expandedEntries[scanId];
  const isBookmarked = item.bookmarked;

  const div = document.createElement('div');
  div.className = `terminal-entry ${animate ? 'entry-animate' : ''}`;
  div.dataset.scanId = scanId;

  div.innerHTML = `
    <div class="entry-main" onclick="toggleExpand('${scanId}')">
      <div class="entry-line-1">
        <span class="entry-timestamp">[${ts}]</span>
        <span class="entry-url">${escapeHtml(item.url || '')}</span>
      </div>
      <div class="entry-line-2">
        <span class="entry-score">Risk Score: <strong>${item.risk_score}/100</strong></span>
        <span class="entry-divider">|</span>
        <span class="entry-threat ${threat.cls}">${threat.label}</span>
      </div>
      <div class="entry-line-3">
        <span class="entry-reason">Reason: ${escapeHtml(reason)}</span>
      </div>
    </div>
    <div class="entry-actions">
      <button class="entry-action-btn bookmark-btn ${isBookmarked ? 'bookmarked' : ''}" 
              onclick="toggleBookmark(event, '${scanId}')" title="Bookmark">
        ${isBookmarked ? '★' : '☆'}
      </button>
      <button class="entry-action-btn delete-btn" onclick="deleteEntry(event, '${scanId}')" title="Delete">✕</button>
      <button class="entry-action-btn expand-btn" onclick="toggleExpand('${scanId}')" title="Expand Details">
        ${isExpanded ? '▲' : '▼'}
      </button>
    </div>
    <div class="entry-details ${isExpanded ? 'expanded' : ''}" id="details-${scanId}">
      <div class="detail-row"><span class="dl">Domain:</span> <span class="dv">${escapeHtml(item.domain || 'N/A')}</span></div>
      <div class="detail-row"><span class="dl">Confidence:</span> <span class="dv">${item.confidence || 'N/A'}%</span></div>
      <div class="detail-row"><span class="dl">Domain Age:</span> <span class="dv">${item.domain_age_days != null ? item.domain_age_days + ' days' : 'Unknown'}</span></div>
      <div class="detail-row"><span class="dl">DNS:</span> <span class="dv ${item.dns_resolves ? 'dv-ok' : 'dv-fail'}">${item.dns_resolves ? 'Resolves ✓' : 'Failed ✗'}</span></div>
      <div class="detail-row"><span class="dl">SSL:</span> <span class="dv ${item.ssl_valid ? 'dv-ok' : 'dv-fail'}">${item.ssl_valid ? 'Valid ✓' : 'Invalid ✗'}</span></div>
      <div class="detail-row"><span class="dl">HTTPS:</span> <span class="dv ${item.is_https ? 'dv-ok' : 'dv-fail'}">${item.is_https ? 'Yes' : 'No'}</span></div>
      <div class="detail-row detail-findings">
        <span class="dl">Findings:</span>
        <ul class="findings-mini">${(item.findings || []).map(f => `<li>${escapeHtml(f)}</li>`).join('')}</ul>
      </div>
      <div class="detail-row"><span class="dl">Recommendation:</span> <span class="dv dv-rec">${escapeHtml(item.recommendation || '')}</span></div>
    </div>
  `;

  return div;
}

// ── Format Timestamp ─────────────────────────────────────
function formatTimestamp(ts) {
  try {
    const d = new Date(ts);
    const pad = (n) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  } catch {
    return ts;
  }
}

// ── Escape HTML ──────────────────────────────────────────
function escapeHtml(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

// ── Toggle Expand ────────────────────────────────────────
function toggleExpand(scanId) {
  expandedEntries[scanId] = !expandedEntries[scanId];
  const details = document.getElementById(`details-${scanId}`);
  const entry = document.querySelector(`[data-scan-id="${scanId}"]`);
  if (details) {
    details.classList.toggle('expanded');
  }
  if (entry) {
    const expandBtn = entry.querySelector('.expand-btn');
    if (expandBtn) expandBtn.textContent = expandedEntries[scanId] ? '▲' : '▼';
  }
}

// ── Toggle Bookmark ──────────────────────────────────────
async function toggleBookmark(event, scanId) {
  event.stopPropagation();
  try {
    const resp = await fetch(`/history/url/${scanId}/bookmark`, { method: 'POST' });
    const data = await resp.json();
    // Update local data
    const item = historyData.find(h => h.scan_id === scanId);
    if (item) item.bookmarked = data.bookmarked;
    renderTerminalEntries();
  } catch (e) {
    console.error('Bookmark error:', e);
  }
}

// ── Delete Entry ─────────────────────────────────────────
async function deleteEntry(event, scanId) {
  event.stopPropagation();
  const entry = document.querySelector(`[data-scan-id="${scanId}"]`);
  if (entry) {
    entry.classList.add('entry-removing');
    await new Promise(r => setTimeout(r, 400));
  }
  try {
    await fetch(`/history/url/${scanId}`, { method: 'DELETE' });
    historyData = historyData.filter(h => h.scan_id !== scanId);
    renderTerminalEntries();
    loadStats();
  } catch (e) {
    console.error('Delete error:', e);
  }
}

// ── Clear All History ────────────────────────────────────
async function clearAllHistory() {
  if (!confirm('⚠️ Are you sure you want to clear ALL scan history? This action cannot be undone.')) return;
  try {
    await fetch('/history/url', { method: 'DELETE' });
    historyData = [];
    renderTerminalEntries();
    loadStats();
  } catch (e) {
    console.error('Clear error:', e);
  }
}

// ── Search Filter ────────────────────────────────────────
function filterHistory() {
  renderTerminalEntries();
}

// ── Category Filter ──────────────────────────────────────
function setFilter(filter, btn) {
  currentFilter = filter;
  document.querySelectorAll('.term-filter').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderTerminalEntries();
}

// ── Hook into existing scanUrl to refresh terminal ───────
const _originalScanUrl = typeof scanUrl === 'function' ? scanUrl : null;

// Override scanUrl to refresh terminal after scan
(function() {
  const origFetch = window.fetch;
  let intercepting = false;

  // We patch at a higher level: after any POST to /scan-url succeeds, reload history
  const origScanUrl = window.scanUrl;
  if (origScanUrl) {
    window.scanUrl = async function() {
      await origScanUrl.call(this);
      // Refresh terminal after scan
      setTimeout(() => {
        loadTerminalHistory();
        loadStats();
      }, 500);
    };
  } else {
    // Fallback: poll for changes when scan completes
    const observer = new MutationObserver(() => {
      const panel = document.getElementById('results-panel');
      if (panel && panel.classList.contains('visible')) {
        setTimeout(() => {
          loadTerminalHistory();
          loadStats();
        }, 300);
      }
    });
    const resultsPanel = document.getElementById('results-panel');
    if (resultsPanel) {
      observer.observe(resultsPanel, { attributes: true, attributeFilter: ['class'] });
    }
  }
})();
