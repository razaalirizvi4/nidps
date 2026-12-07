import * as api from '../api.js';
import { pane } from '../components/pane.js';
import { escapeHtml } from '../components/status.js';

// Same family palette as alerts.js for visual consistency across tabs
const FAMILIES = {
  recon:          { label: 'Recon',        accent: '#22d3ee', bg: 'rgba(34,211,238,0.12)'  },
  'brute-force':  { label: 'Brute Force',  accent: '#fb923c', bg: 'rgba(251,146,60,0.12)'  },
  'dos-ddos':     { label: 'DoS / DDoS',   accent: '#f87171', bg: 'rgba(239,68,68,0.12)'   },
  'botnet-c2':    { label: 'Botnet / C2',  accent: '#c084fc', bg: 'rgba(192,132,252,0.12)' },
  spoofing:       { label: 'Spoofing',     accent: '#a3e635', bg: 'rgba(163,230,53,0.12)'  },
  infiltration:   { label: 'Infiltration', accent: '#fb7185', bg: 'rgba(251,113,133,0.12)' },
  'web-exploit':  { label: 'Web / Exploit',accent: '#fbbf24', bg: 'rgba(251,191,36,0.12)'  },
  anomaly:        { label: 'Anomaly',      accent: '#60a5fa', bg: 'rgba(96,165,250,0.12)'  },
};

function detectFamily(classtype, layers = []) {
  if (!classtype) return layers.includes('L2') ? 'anomaly' : null;
  const k = classtype.toLowerCase();
  if (k === 'anomaly') return 'anomaly';
  if (k === 'risk-score') return null;
  if (/\b(dos|ddos|flood|denial[- ]of[- ]service)\b/.test(k) ||
      ['dos / ddos', 'denial-of-service', 'attempted-dos', 'successful-dos',
       'detection of a denial of service attack', 'attempted denial of service'].some(s => k.includes(s)))
    return 'dos-ddos';
  if (/\b(scan|recon|probe)\b/.test(k) ||
      ['network-scan', 'attempted-recon', 'successful-recon', 'reconnaissance'].some(s => k.includes(s)))
    return 'recon';
  if (/\b(brute|patator|dictionary)\b/.test(k) ||
      ['default-login-attempt', 'brute force'].some(s => k.includes(s)))
    return 'brute-force';
  if (/\b(bot|trojan|c2|mirai|beacon|malware|command.and.control)\b/.test(k) ||
      ['botnet / c2', 'exploit kit activity'].some(s => k.includes(s)))
    return 'botnet-c2';
  if (/\b(spoof|mitm|arp)\b/.test(k)) return 'spoofing';
  if (/\b(infiltrat|lateral|shellcode)\b/.test(k) ||
      ['successful-admin', 'successful-user'].some(s => k.includes(s)))
    return 'infiltration';
  if (/\b(web|exploit|sql|xss|inject)\b/.test(k) ||
      ['web-application-attack', 'exploit-kit'].some(s => k.includes(s)))
    return 'web-exploit';
  return null;
}

function css(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

const _charts = new Map();

function makeChart(id, config) {
  const canvas = document.getElementById(id);
  if (!canvas || !window.Chart) return;
  _charts.get(id)?.destroy();
  _charts.delete(id);
  const c = new window.Chart(canvas.getContext('2d'), config);
  _charts.set(id, c);
}

function destroyAll() {
  for (const [, c] of _charts) c.destroy();
  _charts.clear();
}

// --- Alert timeline (5-min buckets, last 60 min) ---
function parseTs(a) {
  const raw = a.created_at || a.time || '';
  if (!raw) return null;
  if (raw.includes('T') || (raw.includes('-') && raw.length > 8)) {
    const d = new Date(raw);
    return isNaN(d) ? null : d.getTime();
  }
  const parts = raw.split(':').map(Number);
  if (parts.length < 2) return null;
  const d = new Date();
  d.setHours(parts[0], parts[1], parts[2] || 0, 0);
  return d.getTime();
}

function renderTimeline(alerts) {
  const BUCKETS = 12;
  const BUCKET_MS = 5 * 60 * 1000;
  const now = Date.now();

  const labels = [];
  for (let i = BUCKETS - 1; i >= 0; i--) {
    const t = new Date(now - i * BUCKET_MS);
    labels.push(`${String(t.getHours()).padStart(2, '0')}:${String(Math.floor(t.getMinutes() / 5) * 5).padStart(2, '0')}`);
  }

  const counts = {};
  for (const a of alerts) {
    const ts = parseTs(a);
    if (!ts) continue;
    const age = now - ts;
    if (age < 0 || age > BUCKETS * BUCKET_MS) continue;
    const bucket = BUCKETS - 1 - Math.floor(age / BUCKET_MS);
    const fam = detectFamily(a.attack_class, a.layers || []);
    if (!fam) continue;
    if (!counts[fam]) counts[fam] = new Array(BUCKETS).fill(0);
    counts[fam][bucket]++;
  }

  const rule = css('--rule');
  const textSoft = css('--text-soft');

  const datasets = Object.entries(counts).map(([fam, data]) => ({
    label: FAMILIES[fam]?.label || fam,
    data,
    borderColor: FAMILIES[fam]?.accent,
    backgroundColor: FAMILIES[fam]?.bg,
    fill: true,
    tension: 0.35,
    pointRadius: 3,
    pointHoverRadius: 5,
    borderWidth: 1.5,
  }));

  // If no real data yet, show a flat placeholder so the chart isn't empty
  if (!datasets.length) {
    datasets.push({
      label: 'No alerts in window',
      data: new Array(BUCKETS).fill(0),
      borderColor: css('--rule-strong'),
      backgroundColor: 'transparent',
      borderWidth: 1,
      borderDash: [4, 4],
      pointRadius: 0,
    });
  }

  makeChart('dash-timeline', {
    type: 'line',
    data: { labels, datasets },
    options: {
      responsive: true, maintainAspectRatio: false,
      animation: { duration: 200 },
      plugins: {
        legend: {
          display: true, position: 'top',
          labels: { color: textSoft, font: { family: 'IBM Plex Mono', size: 11 }, boxWidth: 12, padding: 16 },
        },
        tooltip: { mode: 'index', intersect: false },
      },
      scales: {
        x: { ticks: { color: textSoft, font: { family: 'IBM Plex Mono', size: 10 }, maxTicksLimit: 12 }, grid: { color: rule } },
        y: { ticks: { color: textSoft, font: { family: 'IBM Plex Mono', size: 10 }, stepSize: 1 }, grid: { color: rule }, min: 0 },
      },
    },
  });
}

// --- Verdict donut ---
function renderDonut(alerts) {
  const counts = { BLOCK: 0, ALERT: 0, PASS: 0 };
  for (const a of alerts) counts[a.decision] = (counts[a.decision] || 0) + 1;
  const rule = css('--rule');
  const textSoft = css('--text-soft');

  makeChart('dash-donut', {
    type: 'doughnut',
    data: {
      labels: ['Block', 'Alert', 'Pass'],
      datasets: [{
        data: [counts.BLOCK, counts.ALERT, counts.PASS],
        backgroundColor: ['#f87171', '#fbbf24', '#6ccb8f'],
        borderColor: rule,
        borderWidth: 2,
        hoverOffset: 6,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      cutout: '62%',
      plugins: {
        legend: {
          position: 'bottom',
          labels: { color: textSoft, font: { family: 'IBM Plex Mono', size: 11 }, padding: 14, boxWidth: 12 },
        },
      },
    },
  });
}

// --- Layer activity bar chart ---
function renderLayers(alerts) {
  const counts = {};
  for (const a of alerts) {
    for (const l of (a.layers || [])) counts[l] = (counts[l] || 0) + 1;
  }
  const labels = Object.keys(counts).sort();
  const rule = css('--rule');
  const textSoft = css('--text-soft');
  const accent = css('--accent');

  makeChart('dash-layers', {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Alerts triggered',
        data: labels.map(l => counts[l]),
        backgroundColor: `${accent}99`,
        borderColor: accent,
        borderWidth: 1,
        borderRadius: 2,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      indexAxis: 'y',
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: textSoft, font: { family: 'IBM Plex Mono', size: 10 }, stepSize: 1 }, grid: { color: rule }, min: 0 },
        y: { ticks: { color: textSoft, font: { family: 'IBM Plex Mono', size: 11 } }, grid: { color: 'transparent' } },
      },
    },
  });
}

// --- Active blocks table ---
function blocksHtml(blocked) {
  if (!blocked.length) return '<p class="muted" style="padding:16px 20px;font-size:13px">no active blocks</p>';
  return `
    <div class="table-wrap scroll-y" style="max-height:220px">
      <table>
        <thead><tr><th>Source IP</th><th>Reason</th><th>Blocked at</th></tr></thead>
        <tbody>
          ${blocked.map(b => `<tr>
            <td style="font-family:var(--mono);font-size:13px">${escapeHtml(b.ip_address)}</td>
            <td style="font-size:12px">${escapeHtml(b.attack_class || '—')}</td>
            <td style="font-size:12px;color:var(--text-soft)">${escapeHtml(b.start_time || '—')}</td>
          </tr>`).join('')}
        </tbody>
      </table>
    </div>`;
}

// --- System health strip ---
function healthHtml(components) {
  const items = components.map(c => {
    const name = c.component || c.name || '';
    const ok = c.state === 'RUNNING' || c.state === 'NORMAL';
    const degraded = c.state === 'DEGRADED' || c.state === 'WARN';
    const color = ok ? 'var(--ok)' : degraded ? 'var(--attention)' : 'var(--problem)';
    return `<div class="dash-health-item">
      <span class="ws-dot" style="background:${color}"></span>
      <span>${escapeHtml(name)}</span>
    </div>`;
  }).join('');
  return `<div class="dash-health-strip">${items}</div>`;
}

export async function renderOverview(root) {
  root.innerHTML = `
    <div class="page-intro"><div><h1>Network Protection Overview</h1></div></div>
    <div style="margin-bottom:24px">
      ${pane('ALERT TIMELINE — LAST 60 MIN',
        '<div class="chart large"><canvas id="dash-timeline"></canvas></div>')}
    </div>
    <div class="mini-grid" style="margin-bottom:24px">
      ${pane('VERDICT BREAKDOWN',
        '<div class="chart"><canvas id="dash-donut"></canvas></div>')}
      ${pane('ACTIVE BLOCKS',
        '<div id="dash-blocks"></div>')}
      ${pane('DETECTION LAYER ACTIVITY',
        '<div class="chart"><canvas id="dash-layers"></canvas></div>')}
    </div>
    <div id="dash-health"></div>`;

  const [alerts, blocked, health] = await Promise.all([
    api.getAlerts(),
    api.getBlockedHosts(),
    api.getHealth(),
  ]);

  renderTimeline(alerts);
  renderDonut(alerts);
  renderLayers(alerts);

  root.querySelector('#dash-blocks').innerHTML = blocksHtml(blocked);
  root.querySelector('#dash-health').innerHTML = pane('SYSTEM HEALTH', healthHtml(health));

  return destroyAll;
}
