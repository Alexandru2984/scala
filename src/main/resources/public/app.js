'use strict';

const state = {
  reports: [],
  summary: null,
  currentRisks: [],
  severityFilter: 'all',
  activeReport: null,
};
const charts = { trend: null, severity: null, status: null };

/* ---------- utils ---------- */
function escapeHtml(unsafe) {
  if (typeof unsafe !== 'string') return unsafe == null ? '' : String(unsafe);
  return unsafe
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
function fmtNum(n) { return (Number(n) || 0).toLocaleString(); }
function fmtTime(t) { try { return new Date(t).toLocaleString(); } catch { return t; } }

function toast(message, type = 'info') {
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; setTimeout(() => el.remove(), 250); }, 3200);
}

/* ---------- theme ---------- */
function applyTheme(theme) {
  if (theme) document.documentElement.setAttribute('data-theme', theme);
  else document.documentElement.removeAttribute('data-theme');
}
function currentTheme() {
  const forced = document.documentElement.getAttribute('data-theme');
  if (forced) return forced;
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}
function toggleTheme() {
  const next = currentTheme() === 'dark' ? 'light' : 'dark';
  applyTheme(next);
  try { localStorage.setItem('logrisk-theme', next); } catch {}
  if (state.activeReport) renderCharts(state.activeReport);
}
(function initTheme() {
  try {
    const saved = localStorage.getItem('logrisk-theme');
    if (saved) applyTheme(saved);
  } catch {}
})();

/* ---------- modal ---------- */
function openModal() { document.getElementById('sampleModal').classList.remove('hidden'); }
function closeModal() { document.getElementById('sampleModal').classList.add('hidden'); }

/* ---------- data loading ---------- */
async function loadAll() {
  try {
    const [reportsRes, summaryRes] = await Promise.all([
      fetch('/api/reports'),
      fetch('/api/summary'),
    ]);
    if (!reportsRes.ok) throw new Error('Not authenticated or failed to load reports.');
    state.reports = await reportsRes.json();
    state.summary = summaryRes.ok ? await summaryRes.json() : null;

    document.getElementById('loading').classList.add('hidden');
    document.getElementById('reportData').classList.remove('hidden');

    if (state.reports.length > 0) {
      renderSummaryTiles();
      renderReport(state.reports[0]);
      renderReportList(state.reports);
    } else {
      document.getElementById('reportData').innerHTML = `
        <div class="empty-state">
          <svg fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="1.5" d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"></path></svg>
          <h3>No reports generated yet</h3>
          <p>Wait for the background job or trigger an analysis manually.</p>
        </div>`;
    }
  } catch (e) {
    console.error(e);
    document.getElementById('loading').innerHTML =
      `<div class="text-danger">Error loading dashboard. Ensure you are logged in.</div>`;
  }
}

/* ---------- summary tiles ---------- */
function renderSummaryTiles() {
  const s = state.summary;
  if (!s) return;
  document.getElementById('valReportCount').innerText = fmtNum(s.totalReports);
  document.getElementById('valTotalRequests').innerText = `${fmtNum(s.totalRequests)} total analyzed`;
  document.getElementById('valTotalRisks').innerText = `${fmtNum(s.totalRiskEvents)} across all reports`;
}

/* ---------- render one report ---------- */
function renderReport(report) {
  state.activeReport = report;
  document.getElementById('valRequests').innerText = fmtNum(report.totalRequests);
  document.getElementById('valClients').innerText = fmtNum(report.uniqueClients);
  document.getElementById('valTime').innerText = fmtTime(report.analyzedAt);
  document.getElementById('valSource').innerText = escapeHtml(report.sourceName);

  const endpoints = safeParse(report.topEndpointsJson, {});
  fillKvTable('#tableEndpoints', endpoints, (k) => `<span class="code-snippet">${escapeHtml(k)}</span>`);

  const agents = safeParse(report.suspiciousAgentsJson, {});
  fillKvTable('#tableAgents', agents, (k) => k ? escapeHtml(k) : '<em>Empty User Agent</em>');

  state.currentRisks = safeParse(report.riskEventsJson, []);
  const highRiskCount = state.currentRisks.filter(r => r.severity === 'high' || r.severity === 'critical').length;
  document.getElementById('valRisks').innerText = fmtNum(highRiskCount);

  document.getElementById('searchRisks').value = '';
  state.severityFilter = 'all';
  syncChips();
  renderRiskTable();
  renderCharts(report);
}

function safeParse(json, fallback) { try { return JSON.parse(json); } catch { return fallback; } }

function fillKvTable(selector, obj, keyRender) {
  const tbody = document.querySelector(`${selector} tbody`);
  tbody.innerHTML = '';
  const entries = Object.entries(obj || {});
  if (entries.length === 0) {
    tbody.innerHTML = `<tr><td colspan="2" style="text-align:center;color:var(--text-muted);">No data</td></tr>`;
    return;
  }
  for (const [k, v] of entries) {
    tbody.innerHTML += `<tr><td>${keyRender(k)}</td><td style="text-align:right;font-weight:600;">${fmtNum(v)}</td></tr>`;
  }
}

/* ---------- risk table ---------- */
function setSeverityFilter(sev) { state.severityFilter = sev; syncChips(); renderRiskTable(); }
function syncChips() {
  document.querySelectorAll('#severityChips .chip').forEach(c =>
    c.classList.toggle('active', c.dataset.sev === state.severityFilter));
}
function currentFilteredRisks() {
  const query = document.getElementById('searchRisks').value.toLowerCase();
  return state.currentRisks.filter(r => {
    const sevOk = state.severityFilter === 'all' || r.severity === state.severityFilter;
    const hay = `${r.reason} ${r.evidence} ${r.relatedIpHash || ''} ${r.severity}`.toLowerCase();
    return sevOk && hay.includes(query);
  });
}
function renderRiskTable() {
  const rows = currentFilteredRisks();
  const tbody = document.querySelector('#tableRisks tbody');
  tbody.innerHTML = '';
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--text-muted);">No risk events matched.</td></tr>`;
    return;
  }
  tbody.innerHTML = rows.map(r => `<tr>
    <td><span class="badge ${escapeHtml(r.severity)}">${escapeHtml(r.severity)}</span></td>
    <td style="font-weight:600;">${escapeHtml(r.reason)}</td>
    <td style="color:var(--text-secondary);">${escapeHtml(r.evidence)}</td>
    <td><span class="code-snippet">${r.relatedIpHash ? escapeHtml(r.relatedIpHash) : '-'}</span></td>
  </tr>`).join('');
}
function filterRisks() { renderRiskTable(); }

function exportRisksCSV() {
  const rows = currentFilteredRisks();
  if (rows.length === 0) return toast('No data to export', 'error');
  const headers = ['Severity', 'Reason', 'Evidence', 'Client Hash', 'First Seen', 'Last Seen', 'Request Count'];
  const esc = (v) => `"${String(v == null ? '' : v).replace(/"/g, '""')}"`;
  const body = rows.map(r => [r.severity, r.reason, r.evidence, r.relatedIpHash || '', r.firstSeen, r.lastSeen, r.requestCount].map(esc).join(','));
  const csv = [headers.map(esc).join(','), ...body].join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `logrisk_risks_${Date.now()}.csv`;
  document.body.appendChild(link); link.click(); link.remove();
  URL.revokeObjectURL(url);
}

/* ---------- charts ---------- */
function statusColor(status) {
  const s = String(status);
  if (s.startsWith('2')) return '#22c55e';
  if (s.startsWith('3')) return '#3b82f6';
  if (s.startsWith('4')) return '#eab308';
  if (s.startsWith('5')) return '#ef4444';
  return '#94a3b8';
}
function baseChartOpts() {
  const grid = cssVar('--border-color');
  const text = cssVar('--text-secondary');
  Chart.defaults.color = text;
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  return { grid, text };
}
function renderCharts(report) {
  renderStatusChart(safeParse(report.statusBreakdownJson, {}));
  renderSeverityChart(state.currentRisks);
  renderTrendChart(state.summary ? state.summary.trend : []);
}
function destroy(name) { if (charts[name]) { charts[name].destroy(); charts[name] = null; } }

function renderStatusChart(statusData) {
  const { grid } = baseChartOpts();
  destroy('status');
  const labels = Object.keys(statusData);
  charts.status = new Chart(document.getElementById('statusChart'), {
    type: 'bar',
    data: { labels, datasets: [{
      data: Object.values(statusData),
      backgroundColor: labels.map(l => statusColor(l) + 'cc'),
      borderColor: labels.map(statusColor), borderWidth: 1, borderRadius: 5,
    }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, grid: { color: grid }, ticks: { precision: 0 } }, x: { grid: { display: false } } },
    },
  });
}

function renderSeverityChart(risks) {
  destroy('severity');
  const order = ['critical', 'high', 'medium', 'low'];
  const colorMap = { critical: '#ef4444', high: '#f97316', medium: '#eab308', low: '#3b82f6' };
  const counts = {};
  risks.forEach(r => { counts[r.severity] = (counts[r.severity] || 0) + 1; });
  const present = order.filter(s => counts[s]);
  const ctx = document.getElementById('severityChart');
  if (present.length === 0) {
    destroy('severity');
    const c = ctx.getContext('2d');
    c.clearRect(0, 0, ctx.width, ctx.height);
    c.fillStyle = cssVar('--text-muted'); c.textAlign = 'center'; c.font = '14px sans-serif';
    c.fillText('No risk events', ctx.width / 2, ctx.height / 2);
    return;
  }
  charts.severity = new Chart(ctx, {
    type: 'doughnut',
    data: { labels: present.map(s => s[0].toUpperCase() + s.slice(1)),
      datasets: [{ data: present.map(s => counts[s]), backgroundColor: present.map(s => colorMap[s]), borderWidth: 0 }] },
    options: { responsive: true, maintainAspectRatio: false, cutout: '62%',
      plugins: { legend: { position: 'bottom', labels: { padding: 14, usePointStyle: true } } } },
  });
}

function renderTrendChart(trend) {
  const { grid } = baseChartOpts();
  destroy('trend');
  const data = Array.isArray(trend) ? trend : [];
  const labels = data.map(d => { try { return new Date(d.analyzedAt).toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + new Date(d.analyzedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); } catch { return ''; } });
  const accent = cssVar('--accent') || '#6366f1';
  charts.trend = new Chart(document.getElementById('trendChart'), {
    type: 'line',
    data: { labels, datasets: [
      { label: 'Requests', data: data.map(d => d.totalRequests), borderColor: accent, backgroundColor: accent + '22', fill: true, tension: 0.3, yAxisID: 'y', pointRadius: 2 },
      { label: 'High-risk events', data: data.map(d => d.highRisk), borderColor: '#ef4444', backgroundColor: 'transparent', tension: 0.3, yAxisID: 'y1', pointRadius: 2 },
    ] },
    options: {
      responsive: true, maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
      plugins: { legend: { position: 'bottom', labels: { usePointStyle: true, padding: 14 } } },
      scales: {
        y: { beginAtZero: true, position: 'left', grid: { color: grid }, ticks: { precision: 0 } },
        y1: { beginAtZero: true, position: 'right', grid: { display: false }, ticks: { precision: 0 } },
        x: { grid: { display: false }, ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 6 } },
      },
    },
  });
}

/* ---------- report history ---------- */
function renderReportList(reports) {
  const tbody = document.querySelector('#tableReports tbody');
  tbody.innerHTML = reports.slice(0, 15).map(r => `<tr>
    <td>${fmtTime(r.analyzedAt)}</td>
    <td><span class="badge neutral">${escapeHtml(r.sourceName)}</span></td>
    <td style="text-align:right;font-weight:600;">${fmtNum(r.totalRequests)}</td>
    <td style="text-align:right;">
      <div class="row" style="justify-content:flex-end;">
        <button class="btn sm" onclick="viewReport('${escapeHtml(r.id)}')">View</button>
        <a class="btn sm" href="/api/reports/${encodeURIComponent(r.id)}/export">Export</a>
        <button class="btn sm danger" onclick="deleteReport('${escapeHtml(r.id)}')" title="Delete">✕</button>
      </div>
    </td>
  </tr>`).join('');
}

async function viewReport(id) {
  try {
    const res = await fetch(`/api/reports/${encodeURIComponent(id)}`);
    if (!res.ok) throw new Error('not found');
    renderReport(await res.json());
    window.scrollTo({ top: 0, behavior: 'smooth' });
  } catch (e) { toast('Could not load report', 'error'); }
}

async function deleteReport(id) {
  if (!confirm('Delete this report permanently?')) return;
  try {
    const res = await fetch(`/api/reports/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (!res.ok) throw new Error('failed');
    toast('Report deleted', 'success');
    await loadAll();
  } catch (e) { toast('Delete failed', 'error'); }
}

/* ---------- actions ---------- */
async function runAnalysis() {
  const btn = document.querySelector('button[onclick="runAnalysis()"]');
  const original = btn.innerHTML;
  btn.innerHTML = `<span class="spinner sm"></span><span class="btn-label">Starting…</span>`;
  btn.disabled = true;
  try {
    const res = await fetch('/api/analyze', { method: 'POST' });
    if (!res.ok) throw new Error('failed');
    toast('Analysis triggered — refreshing…', 'success');
    setTimeout(async () => { await loadAll(); btn.innerHTML = original; btn.disabled = false; }, 3000);
  } catch (e) {
    toast('Error starting analysis', 'error');
    btn.innerHTML = original; btn.disabled = false;
  }
}

async function analyzeSample() {
  const logs = document.getElementById('sampleLogs').value;
  if (!logs.trim()) return toast('Paste some logs first', 'error');
  const btn = document.querySelector('button[onclick="analyzeSample()"]');
  const original = btn.innerHTML;
  btn.innerHTML = 'Analyzing…'; btn.disabled = true;
  try {
    const res = await fetch('/api/analyze/sample', { method: 'POST', body: logs });
    if (!res.ok) throw new Error('failed');
    const report = await res.json();
    closeModal();
    await loadAll();
    renderReport(report);
    window.scrollTo({ top: 0, behavior: 'smooth' });
    toast('Sample analyzed', 'success');
  } catch (e) {
    toast('Error analyzing sample (too large?)', 'error');
  } finally {
    btn.innerHTML = original; btn.disabled = false;
  }
}

loadAll();
