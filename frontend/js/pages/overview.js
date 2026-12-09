import * as api from '../api.js';
import { pane } from '../components/pane.js';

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
      ['default-login-attempt', 'attempt to login', 'brute force'].some(s => k.includes(s)))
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

// --- Attack class breakdown horizontal bar chart ---
function renderDonut(alerts) {
  const counts = {};
  for (const a of alerts) {
    const fam = detectFamily(a.attack_class, a.layers || []);
    if (!fam) continue;
    counts[fam] = (counts[fam] || 0) + 1;
  }

  const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const labels  = sorted.map(([fam]) => FAMILIES[fam]?.label ?? fam);
  const data    = sorted.map(([, n]) => n);
  const bgColors     = sorted.map(([fam]) => FAMILIES[fam]?.accent + 'cc' ?? '#60a5facc');
  const borderColors = sorted.map(([fam]) => FAMILIES[fam]?.accent ?? '#60a5fa');

  const rule = css('--rule');
  const textSoft = css('--text-soft');

  const valueLabelPlugin = {
    id: 'classValueLabels',
    afterDatasetsDraw(chart) {
      const { ctx } = chart;
      const meta = chart.getDatasetMeta(0);
      meta.data.forEach((bar, i) => {
        const value = chart.data.datasets[0].data[i];
        if (!value) return;
        const { x, y } = bar.getProps(['x', 'y'], true);
        ctx.save();
        ctx.fillStyle = textSoft;
        ctx.font = '600 11px "IBM Plex Mono"';
        ctx.textAlign = 'left';
        ctx.textBaseline = 'middle';
        ctx.fillText(value.toLocaleString(), x + 6, y);
        ctx.restore();
      });
    },
  };

  if (!sorted.length) {
    const canvas = document.getElementById('dash-donut');
    if (canvas) canvas.closest('.chart').innerHTML =
      '<p class="muted" style="padding:24px;font-size:13px">no attack data yet</p>';
    return;
  }

  makeChart('dash-donut', {
    type: 'bar',
    plugins: [valueLabelPlugin],
    data: { labels, datasets: [{ data, backgroundColor: bgColors, borderColor: borderColors, borderWidth: 1.5, borderRadius: 0, borderSkipped: false, barThickness: 14 }] },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 350 },
      layout: { padding: { right: 48 } },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: { label: ctx => ` ${ctx.parsed.x.toLocaleString()} alerts` } },
      },
      scales: {
        x: {
          ticks: {
            color: textSoft,
            font: { family: 'IBM Plex Mono', size: 10 },
            callback: v => v >= 1000 ? `${(v / 1000).toFixed(1)}k` : v,
            precision: 0,
          },
          grid: { color: rule },
          min: 0,
        },
        y: {
          ticks: {
            font: { family: 'IBM Plex Mono', size: 11 },
            color: ctx => sorted[ctx.index] ? (FAMILIES[sorted[ctx.index][0]]?.accent ?? textSoft) : textSoft,
          },
          grid: { color: 'transparent' },
        },
      },
    },
  });
}



export async function renderOverview(root) {
  root.innerHTML = `
    <div style="margin-bottom:24px">
      ${pane('ALERT TIMELINE',
        '<div class="chart large"><canvas id="dash-timeline"></canvas></div>')}
    </div>
    <div style="margin-bottom:24px">
      ${pane('ATTACK CLASS BREAKDOWN',
        '<div class="chart large" style="padding:8px 0 4px"><canvas id="dash-donut"></canvas></div>')}
    </div>
  `;

  const sinceIso = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const alerts = await api.getAlerts({ since: sinceIso });

  renderTimeline(alerts);
  renderDonut(alerts);

  return destroyAll;
}
