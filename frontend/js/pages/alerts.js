import * as api from '../api.js';
import { pane } from '../components/pane.js';
import { table } from '../components/table.js';
import { statusPill, escapeHtml } from '../components/status.js';
import { icon } from '../icons.js';

let allAlerts = [];

const _CLASS_TIERS = {
  critical: ['shellcode-detect', 'trojan-activity', 'exploit-kit',
             'successful-admin', 'successful-dos', 'successful-user',
             'successful-recon-largescale', 'large-scale-information-leak',
             // Suricata category strings
             'a network trojan was detected', 'shellcode detect',
             'successful administrator privilege gain', 'successful user privilege gain',
             // Emerging Threats category strings (priority 1)
             'malware command and control activity detected',
             'domain observed used for c2 detected',
             'targeted malicious activity was detected',
             'exploit kit activity detected', 'successful credential theft detected'],
  high:     ['attempted-admin', 'attempted-user', 'attempted-dos',
             'web-application-attack', 'misc-attack', 'denial-of-service',
             'network-scan', 'inappropriate-content',
             // Suricata category strings
             'detection of a network scan', 'detection of a denial of service attack',
             'attempted denial of service', 'attempted administrator privilege gain',
             'attempted user privilege gain', 'web application attack'],
  medium:   ['attempted-recon', 'default-login-attempt', 'bad-unknown',
             'protocol-command-decode', 'web-application-activity',
             'successful-recon-limited', 'system-call-detect',
             // Suricata category strings
             'potentially bad traffic', 'generic protocol command decode',
             'attempted information leak', 'information leak', 'default login attempt',
             // Emerging Threats category strings (priority 2)
             'attempt to login by a default username and password',
             'possibly unwanted program detected', 'possible social engineering attempted',
             'crypto currency mining activity detected',
             'device retrieving external ip address detected'],
  low:      ['policy-violation', 'misc-activity', 'unusual-client-port-connection',
             'unsuccessful-user', 'tcp-connection',
             // Suricata category strings
             'misc activity', 'not suspicious traffic', 'unknown traffic',
             'potentially unwanted software'],
};

function classBadge(classtype, layers = []) {
  let label = classtype;
  let tier = 'info';
  if (!label) {
    if (layers.includes('L2')) { label = 'anomaly'; tier = 'medium'; }
    else if (layers.includes('HOST')) { label = 'risk-score'; tier = 'low'; }
    else return '<span class="muted">—</span>';
  } else {
    const key = label.toLowerCase();
    for (const [t, list] of Object.entries(_CLASS_TIERS)) {
      if (list.includes(key)) { tier = t; break; }
    }
  }
  return `<span class="class-badge" style="color:var(--sev-${tier})">${escapeHtml(label)}</span>`;
}

const _LEGEND_HTML = ['critical', 'high', 'medium', 'low', 'info']
  .map((t) => `<span class="class-badge" style="color:var(--sev-${t})">${t}</span>`)
  .join('');

function showEvidenceModal(alert, evidence) {
  if (!alert) return;
  const tone = alert.decision === 'BLOCK' ? 'red' : alert.decision === 'PASS' ? 'green' : 'amber';
  const evidenceLines = evidence
    .map((e) => `<b>layer ${escapeHtml(e.layer)}</b><span>${e.evidence_type === 'SIGNATURE' ? `signature match / rule sid ${escapeHtml(e.signature_id ?? '—')}` : e.predicted_class ? `predicted class: ${escapeHtml(e.predicted_class)} / confidence ${escapeHtml(e.confidence ?? '—')}` : `anomaly score: ${escapeHtml(e.score ?? '—')}`}</span>`)
    .join('');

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
        <p><b>${escapeHtml(alert.attack_class || 'UNKNOWN')}</b><br/>${escapeHtml(alert.host_ip)} → ${escapeHtml(alert.dst || '—')}</p>
        <div class="evidence">
          <p>${statusPill(`final verdict: ${alert.decision}`, tone)}</p>
          <p>risk score <b class="amber">${escapeHtml(alert.risk ?? '—')}/100</b></p>
          <hr/>
          ${evidenceLines || '<span class="muted">no evidence rows recorded</span>'}
        </div>
        <p class="pane-note">decision made because signature and model evidence exceeded the configured host risk threshold.</p>
      </div>
    </div>`;
  document.body.appendChild(backdrop);

  function close() {
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
  }
  function onKey(e) { if (e.key === 'Escape') close(); }
  backdrop.addEventListener('click', (e) => {
    if (e.target === backdrop || e.target.closest('#evidence-close')) close();
  });
  document.addEventListener('keydown', onKey);
}

async function renderList(root, query = '') {
  const filtered = allAlerts.filter(
    (a) => a.host_ip.includes(query) || (a.attack_class || '').toLowerCase().includes(query.toLowerCase()) || a.decision.toLowerCase().includes(query.toLowerCase()),
  );
  const rows = filtered.map((a) => [
    escapeHtml(a.time || a.created_at || ''),
    escapeHtml(a.host_ip),
    escapeHtml(a.dst || '—'),
    classBadge(a.attack_class, a.layers || []),
    escapeHtml((a.layers || []).join(', ')),
    escapeHtml(a.confidence ?? '—'),
    statusPill(a.decision, a.decision === 'BLOCK' ? 'red' : a.decision === 'PASS' ? 'green' : 'amber'),
  ]);
  root.querySelector('#alerts-list').innerHTML = pane(
    'DETECTION RESULTS',
    `<div class="filter-row">
       <div class="input-wrap">${icon('search')}<input id="alert-filter" aria-label="Filter alerts" placeholder="filter IP, type, verdict" value="${escapeHtml(query)}"/></div>
       <span class="muted">${filtered.length} events</span>
     </div>
     <div class="class-legend">${_LEGEND_HTML}</div>
     ${table(['Time', 'Source', 'Destination', 'Classification', 'Layer', 'Conf.', 'Verdict'], rows, {
       rowAttrs: (row, i) => `data-verdict-id="${filtered[i].verdict_id}"`,
       wrapClassName: 'scroll-y',
     })}`,
    {},
  );
  root.querySelector('#alert-filter').addEventListener('input', (e) => renderList(root, e.target.value));
}

async function selectAlert(verdictId) {
  const alert = allAlerts.find((a) => a.verdict_id === verdictId);
  const evidence = await api.getAlertEvidence(verdictId);
  showEvidenceModal(alert, evidence);
}

export async function renderAlerts(root) {
  allAlerts = await api.getAlerts();

  root.innerHTML = `
    <div class="page-intro"><div><h1>Intrusion Alerts</h1></div></div>
    <div id="alerts-list"></div>`;

  await renderList(root);

  function onClick(e) {
    const row = e.target.closest('tr[data-verdict-id]');
    if (row) selectAlert(Number(row.dataset.verdictId));
  }
  root.addEventListener('click', onClick);
  return () => root.removeEventListener('click', onClick);
}
