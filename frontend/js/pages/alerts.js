import * as api from '../api.js';
import { pane } from '../components/pane.js';
import { table } from '../components/table.js';
import { statusPill, escapeHtml } from '../components/status.js';
import { icon } from '../icons.js';
import { termButton } from '../components/button.js';

let allAlerts = [];
const PAGE_SIZE = 50; // mirrors services/dashboard/api.py's default `limit`
// Pages already fetched, in order (pages[0] is newest). Next re-fetches via the keyset cursor
// only when it needs a page past what's cached; Prev just steps back through the cache -- no
// backend support needed for "give me newer rows", which keyset pagination doesn't provide.
let pages = [];
let pageIndex = 0;
let exhausted = false; // true once a fetch for the next page came back short/empty
let loading = false; // guards against a second "next" fetch firing before the first resolves

// Attack families from the project's unified taxonomy (report Table 5.1).
const _FAMILIES = {
  recon:          { label: 'Reconnaissance', bg: 'rgba(34,211,238,0.09)',   accent: '#22d3ee' },
  'brute-force':  { label: 'Brute Force',    bg: 'rgba(251,146,60,0.10)',  accent: '#fb923c' },
  'dos-ddos':     { label: 'DoS / DDoS',     bg: 'rgba(239,68,68,0.10)',   accent: '#f87171' },
  'botnet-c2':    { label: 'Botnet / C2',    bg: 'rgba(192,132,252,0.10)', accent: '#c084fc' },
  spoofing:       { label: 'Spoofing',       bg: 'rgba(163,230,53,0.09)',  accent: '#a3e635' },
  infiltration:   { label: 'Infiltration',   bg: 'rgba(251,113,133,0.10)', accent: '#fb7185' },
  'web-exploit':  { label: 'Web / Exploit',  bg: 'rgba(251,191,36,0.10)',  accent: '#fbbf24' },
  anomaly:        { label: 'Anomaly',        bg: 'rgba(96,165,250,0.10)',  accent: '#60a5fa' },
};

function detectFamily(classtype, layers = []) {
  if (!classtype) return layers.includes('L2') ? 'anomaly' : null;
  const k = classtype.toLowerCase();
  if (k === 'anomaly') return 'anomaly';
  if (k === 'risk-score') return null;
  if (/\b(dos|ddos|flood|denial[- ]of[- ]service)\b/.test(k) ||
      ['dos / ddos', 'denial-of-service', 'attempted-dos', 'successful-dos',
       'detection of a denial of service attack', 'attempted denial of service'].some((s) => k.includes(s)))
    return 'dos-ddos';
  if (/\b(scan|recon|probe)\b/.test(k) ||
      ['network-scan', 'attempted-recon', 'successful-recon',
       'detection of a network scan', 'reconnaissance'].some((s) => k.includes(s)))
    return 'recon';
  if (/\b(brute|patator|dictionary)\b/.test(k) ||
      ['default-login-attempt', 'attempt to login', 'brute force'].some((s) => k.includes(s)))
    return 'brute-force';
  if (/\b(bot|trojan|c2|mirai|beacon|malware|command.and.control)\b/.test(k) ||
      ['a network trojan was detected', 'malware command and control',
       'domain observed used for c2', 'targeted malicious activity',
       'botnet / c2', 'exploit kit activity'].some((s) => k.includes(s)))
    return 'botnet-c2';
  if (/\b(spoof|mitm|arp)\b/.test(k) || k.includes('spoofing'))
    return 'spoofing';
  if (/\b(infiltrat|lateral|shellcode)\b/.test(k) ||
      ['successful-admin', 'successful-user', 'successful administrator',
       'successful user privilege', 'shellcode detect'].some((s) => k.includes(s)))
    return 'infiltration';
  if (/\b(web|exploit|sql|xss|inject)\b/.test(k) ||
      ['web-application-attack', 'web application attack', 'exploit-kit'].some((s) => k.includes(s)))
    return 'web-exploit';
  return null;
}

function classBadge(classtype, layers = []) {
  let label = classtype;
  if (!label) {
    if (layers.includes('L2')) label = 'anomaly';
    else if (layers.includes('HOST')) label = 'risk-score';
    else return '<span class="muted">—</span>';
  }
  const family = detectFamily(label, layers);
  const color = family ? _FAMILIES[family].accent : 'var(--text-soft)';
  return `<span class="class-badge" style="color:${color}">${escapeHtml(label)}</span>`;
}

// Keep severity tiers only for picking the worst representative class from a group.
const _CLASS_TIERS = {
  critical: ['shellcode-detect','trojan-activity','exploit-kit','successful-admin',
             'successful-dos','successful-user','successful-recon-largescale',
             'large-scale-information-leak','a network trojan was detected','shellcode detect',
             'successful administrator privilege gain','successful user privilege gain',
             'malware command and control activity detected','domain observed used for c2 detected',
             'targeted malicious activity was detected','exploit kit activity detected',
             'successful credential theft detected'],
  high:     ['attempted-admin','attempted-user','attempted-dos','web-application-attack',
             'misc-attack','denial-of-service','network-scan','inappropriate-content',
             'detection of a network scan','detection of a denial of service attack',
             'attempted denial of service','attempted administrator privilege gain',
             'attempted user privilege gain','web application attack'],
  medium:   ['attempted-recon','default-login-attempt','bad-unknown','protocol-command-decode',
             'web-application-activity','successful-recon-limited','system-call-detect',
             'potentially bad traffic','generic protocol command decode',
             'attempted information leak','information leak','default login attempt',
             'attempt to login by a default username and password',
             'possibly unwanted program detected','possible social engineering attempted',
             'crypto currency mining activity detected',
             'device retrieving external ip address detected'],
  low:      ['policy-violation','misc-activity','unusual-client-port-connection',
             'unsuccessful-user','tcp-connection','misc activity','not suspicious traffic',
             'unknown traffic','potentially unwanted software'],
};
const _TIER_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

// Pick the most severe { label, layers } from a group, used to colour the row.
function worstClassEntry(group) {
  let best = null;
  for (const a of group) {
    let label = a.attack_class;
    let tier = 'info';
    const layers = a.layers || [];
    if (!label) {
      if (layers.includes('L2')) { label = 'anomaly'; tier = 'medium'; }
      else if (layers.includes('HOST')) { label = 'risk-score'; tier = 'low'; }
      else continue;
    } else {
      const key = label.toLowerCase();
      for (const [t, list] of Object.entries(_CLASS_TIERS)) {
        if (list.includes(key)) { tier = t; break; }
      }
    }
    if (!best || _TIER_ORDER.indexOf(tier) < _TIER_ORDER.indexOf(best.tier)) {
      best = { label, layers, tier };
    }
  }
  return best;
}

function worstClassBadge(group) {
  const entry = worstClassEntry(group);
  if (!entry) return '<span class="muted">—</span>';
  return classBadge(entry.label, entry.layers);
}

function worstFamily(group) {
  const entry = worstClassEntry(group);
  return entry ? detectFamily(entry.label, entry.layers) : null;
}

function worstVerdict(group) {
  if (group.some((a) => a.decision === 'BLOCK')) return 'BLOCK';
  if (group.some((a) => a.decision === 'ALERT')) return 'ALERT';
  return 'PASS';
}

function renderLegend(activeFamily) {
  const isAll = activeFamily === null;
  const allBtn = `<button class="legend-btn${isAll ? ' active' : ''}" data-family="">all</button>`;
  const familyBtns = Object.entries(_FAMILIES)
    .map(([key, f]) => `<button class="legend-btn${activeFamily === key ? ' active' : ''}" data-family="${key}" style="color:${f.accent};background:${f.bg}">${f.label}</button>`)
    .join('');
  return allBtn + familyBtns;
}

function showHostAlertsModal(ip, alerts) {
  const alertRows = alerts.map((a) => {
    const tone = a.decision === 'BLOCK' ? 'red' : a.decision === 'PASS' ? 'green' : 'amber';
    const layers = (a.layers || []).join(', ') || '—';
    const family = detectFamily(a.attack_class, a.layers || []);
    const bgStyle = family ? `background:${_FAMILIES[family].bg};` : '';
    return `<tr data-verdict-id="${a.verdict_id}" style="${bgStyle}cursor:pointer">
      <td style="font-size:12px;white-space:nowrap">${escapeHtml(a.time || a.created_at || '')}</td>
      <td>${escapeHtml(a.dst || '—')}</td>
      <td>${classBadge(a.attack_class, a.layers || [])}</td>
      <td>${escapeHtml(layers)}</td>
      <td>${statusPill(a.decision, tone)}</td>
    </tr>`;
  }).join('');

  const backdrop = document.createElement('div');
  backdrop.className = 'dialog-backdrop';
  backdrop.innerHTML = `
    <div class="dialog-box host-alerts-modal-box" role="dialog" aria-modal="true" aria-labelledby="host-alerts-title">
      <header>
        <span id="host-alerts-title">[ ALERTS FROM ${escapeHtml(ip)} ]</span>
        <button class="dialog-close" id="host-alerts-close" aria-label="Close">${icon('x', { size: 14 })}</button>
      </header>
      <div class="host-alerts-modal-body">
        <p class="muted">${alerts.length} alert${alerts.length !== 1 ? 's' : ''} from this source — click a row for evidence</p>
        <div class="table-wrap host-alerts-table">
          <table>
            <thead><tr>
              <th>TIME</th><th>DESTINATION</th><th>CLASSIFICATION</th><th>LAYER</th><th>VERDICT</th>
            </tr></thead>
            <tbody>${alertRows}</tbody>
          </table>
        </div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  function close() {
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
  }
  function onKey(e) {
    if (e.key === 'Escape') {
      const all = document.querySelectorAll('.dialog-backdrop');
      if (all[all.length - 1] === backdrop) close();
    }
  }
  backdrop.addEventListener('click', async (e) => {
    if (e.target === backdrop || e.target.closest('#host-alerts-close')) { close(); return; }
    const row = e.target.closest('tr[data-verdict-id]');
    if (row) {
      const verdictId = Number(row.dataset.verdictId);
      const alert = alerts.find((a) => a.verdict_id === verdictId);
      const evidence = await api.getAlertEvidence(verdictId);
      showEvidenceModal(alert, evidence);
    }
  });
  document.addEventListener('keydown', onKey);
}

function showEvidenceModal(alert, evidence) {
  if (!alert) return;
  const tone = alert.decision === 'BLOCK' ? 'red' : alert.decision === 'PASS' ? 'green' : 'amber';
  const evidenceLines = evidence
    .map((e) => {
      let detail;
      if (e.evidence_type === 'SIGNATURE') {
        detail = `signature match${e.signature_id ? ` / rule sid ${escapeHtml(String(e.signature_id))}` : ''}`;
      } else if (e.predicted_class) {
        detail = `predicted class: ${escapeHtml(e.predicted_class)} / confidence ${escapeHtml(String(e.confidence ?? '—'))}`;
      } else {
        detail = `anomaly score: ${escapeHtml(String(e.score ?? '—'))}`;
      }
      return `<b>layer ${escapeHtml(e.layer)}</b><span>${detail}</span>`;
    })
    .join('');

  // Attack class: null means the anomaly detector flagged it without a specific class label
  const classLabel = alert.attack_class || 'unclassified (anomaly)';
  const flow = alert.dst
    ? `${escapeHtml(alert.host_ip)} → ${escapeHtml(alert.dst)}`
    : escapeHtml(alert.host_ip);
  const riskHtml = alert.risk != null
    ? `<p>risk score <b class="amber">${escapeHtml(String(alert.risk))}/100</b></p>`
    : '';

  const backdrop = document.createElement('div');
  backdrop.className = 'dialog-backdrop';
  backdrop.innerHTML = `
    <div class="dialog-box evidence-modal-box" role="dialog" aria-modal="true" aria-labelledby="evidence-title">
      <header>
        <span id="evidence-title">[ ALERT EVIDENCE ]</span>
        <button class="dialog-close" id="evidence-close" aria-label="Close">${icon('x', { size: 14 })}</button>
      </header>
      <div class="evidence-modal-body">
        <p class="muted">event ${escapeHtml(alert.time || alert.created_at || '')}</p>
        <p><b>${escapeHtml(classLabel)}</b><br/>${flow}</p>
        <div class="evidence">
          <p>${statusPill(`final verdict: ${alert.decision}`, tone)}</p>
          ${riskHtml}
          <hr/>
          ${evidenceLines || '<span class="muted">no evidence rows recorded</span>'}
        </div>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  function close() {
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
  }
  function onKey(e) {
    if (e.key === 'Escape') {
      const all = document.querySelectorAll('.dialog-backdrop');
      if (all[all.length - 1] === backdrop) close();
    }
  }
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop || e.target.closest('#evidence-close')) close();
  });
  document.addEventListener('keydown', onKey);
}

async function renderList(root, query = '', familyFilter = null) {
  const textFiltered = allAlerts.filter(
    (a) => a.host_ip.includes(query) ||
           (a.attack_class || '').toLowerCase().includes(query.toLowerCase()) ||
           a.decision.toLowerCase().includes(query.toLowerCase()),
  );

  const groups = new Map();
  for (const a of textFiltered) {
    if (!groups.has(a.host_ip)) groups.set(a.host_ip, []);
    groups.get(a.host_ip).push(a);
  }

  let groupEntries = [...groups.entries()];
  if (familyFilter) {
    groupEntries = groupEntries.filter(([, group]) => worstFamily(group) === familyFilter);
  }
  const filteredCount = groupEntries.reduce((sum, [, group]) => sum + group.length, 0);

  const rows = groupEntries.map(([ip, group]) => {
    const latest = group[0];
    return [
      escapeHtml(latest.time || latest.created_at || ''),
      escapeHtml(ip),
      String(group.length),
      worstClassBadge(group),
    ];
  });

  const alertsList = root.querySelector('#alerts-list');
  if (!alertsList.querySelector('#alert-filter')) {
    alertsList.innerHTML = pane(
      'DETECTION RESULTS',
      `<div class="filter-row">
         <div class="input-wrap">${icon('search')}<input id="alert-filter" aria-label="Filter alerts" placeholder="filter IP, type, verdict"/></div>
         <span id="alert-count" class="muted"></span>
       </div>
       <div id="class-legend" class="class-legend"></div>
       <div id="alert-results"></div>
       <div class="filter-row" id="alert-pager">
         <span id="alert-prev">${termButton('‹ prev')}</span>
         <span id="alert-page-label" class="muted"></span>
         <span id="alert-next">${termButton('next ›')}</span>
       </div>`,
      {},
    );
    alertsList.querySelector('#alert-filter').addEventListener('input', (e) => {
      const legend = alertsList.querySelector('#class-legend');
      const active = legend.dataset.activeFamily || null;
      renderList(root, e.target.value, active);
    });
    alertsList.querySelector('#class-legend').addEventListener('click', (e) => {
      const btn = e.target.closest('.legend-btn');
      if (!btn) return;
      const clicked = btn.dataset.family;
      const legend = alertsList.querySelector('#class-legend');
      const current = legend.dataset.activeFamily || null;
      const newFamily = !clicked ? null : clicked === current ? null : clicked;
      renderList(root, alertsList.querySelector('#alert-filter').value, newFamily);
    });
    alertsList.querySelector('#alert-prev').addEventListener('click', () => goToPage(root, -1));
    alertsList.querySelector('#alert-next').addEventListener('click', () => goToPage(root, 1));
  }

  const legendEl = alertsList.querySelector('#class-legend');
  legendEl.dataset.activeFamily = familyFilter || '';
  legendEl.innerHTML = renderLegend(familyFilter);

  alertsList.querySelector('#alert-count').textContent =
    `${groupEntries.length} source${groupEntries.length !== 1 ? 's' : ''} · ${filteredCount} events`;
  alertsList.querySelector('#alert-results').innerHTML = table(
    ['Last Seen', 'Source IP', 'Alerts', 'Worst Class'],
    rows,
    {
      rowAttrs: (row, i) => {
        const [ip, group] = groupEntries[i];
        const family = worstFamily(group);
        const style = family ? ` style="background:${_FAMILIES[family].bg}"` : '';
        return `data-host-ip="${escapeHtml(ip)}"${style}`;
      },
      wrapClassName: 'scroll-y',
    },
  );

  alertsList.querySelector('#alert-prev button').disabled = pageIndex === 0 || loading;
  alertsList.querySelector('#alert-next button').disabled =
    loading || (pageIndex >= pages.length - 1 && exhausted);
  alertsList.querySelector('#alert-page-label').textContent = `page ${pageIndex + 1}`;
}

// Steps to an already-cached page (direction -1/+1), or fetches the next page via the keyset
// cursor from the last row of the last cached page when stepping past what's cached. Preserves
// the current filter/family-legend selection across the page change.
async function goToPage(root, direction) {
  if (loading) return;
  const alertsList = root.querySelector('#alerts-list');
  const query = alertsList.querySelector('#alert-filter')?.value || '';
  const activeFamily = alertsList.querySelector('#class-legend')?.dataset.activeFamily || null;

  if (direction < 0) {
    if (pageIndex === 0) return;
    pageIndex -= 1;
  } else if (pageIndex < pages.length - 1) {
    pageIndex += 1;
  } else if (!exhausted) {
    loading = true;
    try {
      const lastPage = pages[pages.length - 1];
      const last = lastPage[lastPage.length - 1];
      const nextPage = await api.getAlerts({
        before_created_at: last.created_at,
        before_verdict_id: last.verdict_id,
      });
      if (nextPage.length === 0) {
        exhausted = true;
        // no new page to show; the render below just re-renders the current one with Next
        // now disabled, instead of leaving a live-looking button that does nothing on click.
      } else {
        pages.push(nextPage);
        pageIndex = pages.length - 1;
        if (nextPage.length < PAGE_SIZE) exhausted = true;
      }
    } finally {
      loading = false;
    }
  } else {
    return;
  }
  allAlerts = pages[pageIndex];
  await renderList(root, query, activeFamily);
}

export async function renderAlerts(root) {
  pages = [await api.getAlerts({ limit: PAGE_SIZE })]; // send it explicitly -- see PAGE_SIZE above
  pageIndex = 0;
  exhausted = pages[0].length < PAGE_SIZE;
  allAlerts = pages[0];

  root.innerHTML = `

    <div id="alerts-list"></div>`;

  await renderList(root);

  function onClick(e) {
    const row = e.target.closest('tr[data-host-ip]');
    if (!row) return;
    const ip = row.dataset.hostIp;
    const ipAlerts = allAlerts.filter((a) => a.host_ip === ip);
    showHostAlertsModal(ip, ipAlerts);
  }
  root.addEventListener('click', onClick);
  return () => root.removeEventListener('click', onClick);
}
