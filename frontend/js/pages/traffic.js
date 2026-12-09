import * as api from '../api.js';
import { pane } from '../components/pane.js';
import { table } from '../components/table.js';
import { escapeHtml } from '../components/status.js';
import { icon } from '../icons.js';
import { state } from '../state.js';

function css(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

const _charts = new Map();

function makeChart(id, config) {
  const canvas = document.getElementById(id);
  if (!canvas || !window.Chart) return;
  _charts.get(id)?.destroy();
  _charts.delete(id);
  _charts.set(id, new window.Chart(canvas.getContext('2d'), config));
}

function destroyAll() {
  for (const c of _charts.values()) c.destroy();
  _charts.clear();
}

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

function renderTopSources(alerts, hosts) {
  const counts = {};
  for (const a of alerts) {
    const ip = a.host_ip || a.src_ip || '';
    if (!ip) continue;
    counts[ip] = (counts[ip] || 0) + 1;
  }

  const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 10);

  const rule = css('--rule');
  const textSoft = css('--text-soft');

  if (!sorted.length) {
    const canvas = document.getElementById('traffic-chart');
    if (canvas) canvas.closest('.chart').innerHTML = '<p class="muted" style="padding:24px;font-size:13px">no source data yet</p>';
    return;
  }

  const riskMap = {};
  for (const h of hosts) riskMap[h.ip_address] = Number(h.risk_score || 0);

  const labels = sorted.map(([ip]) => ip);
  const data   = sorted.map(([, n]) => n);
  const bgColors = sorted.map(([ip]) => {
    const r = riskMap[ip] ?? -1;
    if (r >= 70) return 'rgba(248,113,113,0.82)';
    if (r >= 40) return 'rgba(251,191,36,0.82)';
    if (r >= 0)  return 'rgba(108,203,143,0.82)';
    return 'rgba(96,165,250,0.82)';
  });
  const borderColors = sorted.map(([ip]) => {
    const r = riskMap[ip] ?? -1;
    if (r >= 70) return '#f87171';
    if (r >= 40) return '#fbbf24';
    if (r >= 0)  return '#6ccb8f';
    return '#60a5fa';
  });

  makeChart('traffic-chart', {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Detections',
        data,
        backgroundColor: bgColors,
        borderColor: borderColors,
        borderWidth: 1.5,
        borderRadius: 4,
        borderSkipped: false,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 300 },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: { label: ctx => ` ${ctx.parsed.x} detection${ctx.parsed.x !== 1 ? 's' : ''}` },
        },
      },
      scales: {
        x: {
          ticks: { color: textSoft, font: { family: 'IBM Plex Mono', size: 10 }, precision: 0 },
          grid: { color: rule },
          min: 0,
        },
        y: {
          ticks: { color: textSoft, font: { family: 'IBM Plex Mono', size: 11 } },
          grid: { color: 'transparent' },
        },
      },
    },
  });
}

export async function renderTraffic(root) {
  const overview = state.get('live');
  const [hosts, alerts] = await Promise.all([api.getHosts(), api.getAlerts()]);

  // Compute detections in the last hour from real alert timestamps
  const oneHourAgo = Date.now() - 60 * 60 * 1000;
  const recentCount = alerts.filter(a => { const ts = parseTs(a); return ts && ts >= oneHourAgo; }).length;

  root.innerHTML = `
    
    <div class="mini-grid">
      ${pane('DETECTIONS / HR', `<b class="big-number">${recentCount.toLocaleString()}</b><span class="muted">last 60 minutes</span>`)}
      ${pane('FLOWS ANALYZED', `<b class="big-number">${overview.flows_analyzed.toLocaleString()}</b><span class="muted">last 24 hours</span>`)}
      ${pane('CONNECTED DEVICES', `<b class="big-number">${hosts.length}</b><span class="muted">tracked hosts</span>`)}
    </div>
    ${pane('TOP ACTIVE SOURCES', `<div class="chart large"><canvas id="traffic-chart"></canvas></div>`)}
    <div id="devices-pane"></div>`;

  renderTopSources(alerts, hosts);

  function renderDevices(query = '') {
    const shown = hosts.filter((h) => `${h.ip_address} ${h.hostname || ''}`.toLowerCase().includes(query.toLowerCase()));
    const rows = shown.map((h) => [
      escapeHtml(h.ip_address),
      escapeHtml(h.hostname || '—'),
      `<span class="${Number(h.risk_score) > 60 ? 'red' : ''}">${escapeHtml(h.risk_score ?? 0)}</span>`,
      escapeHtml(h.last_seen || '—'),
    ]);
    const devicesPane = root.querySelector('#devices-pane');
    if (!devicesPane.querySelector('#device-filter')) {
      devicesPane.innerHTML = pane(
        'CONNECTED DEVICES AND FLOWS',
        `<div class="filter-row">
           <div class="input-wrap">${icon('search')}<input id="device-filter" aria-label="Filter devices" placeholder="filter by host or IP"/></div>
           <span id="device-count" class="muted"></span>
         </div>
         <div id="device-results"></div>`,
      );
      devicesPane.querySelector('#device-filter').addEventListener('input', (e) => renderDevices(e.target.value));
    }
    devicesPane.querySelector('#device-count').textContent = `showing ${shown.length} / ${hosts.length}`;
    devicesPane.querySelector('#device-results').innerHTML = table(['Device / IP', 'Hostname', 'Risk', 'Last Activity'], rows);
  }
  renderDevices();

  return destroyAll;
}
