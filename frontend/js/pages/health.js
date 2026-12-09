import * as api from '../api.js';
import { pane } from '../components/pane.js';
import { table } from '../components/table.js';
import { statusPill, escapeHtml } from '../components/status.js';

export async function renderHealth(root) {
  const components = await api.getHealth();
  const rows = components.map((c) => [
    escapeHtml(c.component),
    statusPill(c.state, c.state === 'RUNNING' || c.state === 'NORMAL' ? 'green' : c.state === 'DEGRADED' ? 'amber' : 'red'),
    escapeHtml(c.detected_at || '—'),
    `<span class="muted">${escapeHtml(c.recovered_at || 'none recorded')}</span>`,
  ]);

  root.innerHTML = pane('COMPONENT STATUS', table(['Component', 'Status', 'Last Successful Check', 'Last Failure'], rows));
}
