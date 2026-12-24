// Cluster node table. Reads the existing operations endpoint; text is never HTML.
const bytes = (n) => n == null ? '—' : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / 1048576).toFixed(1)} MiB`;
const when = (t) => { const d = new Date(t); return !t || Number.isNaN(d.getTime()) || d.getFullYear() < 2000 ? '—' : d.toLocaleString(); };
const chip = (ok, text) => { const s = document.createElement('span'); s.className = ok ? 'chip ok' : 'chip warn'; s.textContent = text; return s; };
function row(cells) {
 const tr = document.createElement('tr');
 for (const value of cells) { const td = document.createElement('td'); if (value instanceof Node) td.append(value); else td.textContent = String(value); tr.append(td); }
 return tr;
}
function message(body, span, text) { const tr = row([text]); tr.firstChild.colSpan = span; body.replaceChildren(tr); }

export function initCluster() {
 const panel = document.querySelector('[data-cluster]');
 if (!panel) return;
 const summary = panel.querySelector('[data-cluster-summary]');
 const members = panel.querySelector('[data-cluster-members]');
 const nodes = panel.querySelector('[data-cluster-nodes]');
 const events = panel.querySelector('[data-cluster-events]');
 let loading = false, stopped = false, timer;
 // Poll only while this section is shown and the session is alive.
 const section = panel.closest?.('[data-panel]') || panel;
 const shown = () => !document.hidden && !section.hidden;
 const stop = () => { stopped = true; clearInterval(timer); };
 async function refresh(force) {
  if (stopped || loading || (force !== true && !shown())) return;
  loading = true;
  const controller = new AbortController(); const abortTimer = setTimeout(() => controller.abort(), 8000);
  try {
   const response = await fetch('/rauthmgmt/stats/operations', { credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: controller.signal, headers: { Accept: 'application/json' } });
   if (response.status === 401 || response.status === 403) { stop(); summary.textContent = 'Administrator access ended. Sign in again.'; return; }
   if (!response.ok) throw new Error('unavailable');
   const data = await response.json();
   const ha = data.ha_observation && typeof data.ha_observation === 'object' ? data.ha_observation : null;
   if (!ha || !ha.configured) { summary.textContent = 'No HA observation source is configured on this node.'; message(members, 5, 'Not configured.'); message(events, 4, 'Not configured.'); }
   else {
    summary.textContent = ha.available ? `State ${ha.state} · Quorum ${ha.quorum_available ? 'available' : 'lost'} (${ha.healthy_voters}/3 voters)` : 'Current HA status is unknown; last observation shown.';
    members.replaceChildren();
    const now = Date.now();
    for (const m of ha.report?.members || []) {
     const expires = m.certificate_expires_at ? new Date(m.certificate_expires_at).getTime() : NaN;
     const soon = !Number.isNaN(expires) && expires - now < 14 * 86400000;
     const cert = Number.isNaN(expires) ? '—' : chip(!soon, when(m.certificate_expires_at) + (soon ? ' (renew soon)' : ''));
     members.append(row([m.name, m.leader_verified ? 'primary (verified)' : m.role, bytes(m.lag_bytes), cert, chip(!m.issue && m.database_ready, m.issue || (m.database_ready ? 'Ready' : 'Not ready'))]));
    }
    if (!members.children.length) message(members, 5, 'No observation yet.');
    events.replaceChildren();
    for (const e of [...(ha.events || [])].reverse()) events.append(row([when(e.at), e.kind, e.from, e.to]));
    if (!events.children.length) message(events, 4, 'No changes observed.');
   }
   nodes.replaceChildren();
   for (const n of data.policy?.nodes || []) {
    const state = n.report?.profile_mismatch
     ? chip(false, `Worker profile fingerprint mismatch on ${n.node_id}: update worker-profiles.json`)
     : chip(n.confirmed, n.confirmed ? 'Confirmed' : (n.recent ? 'Pending' : 'Awaiting report'));
    nodes.append(row([`${n.node_id} (${n.role || 'unassigned'})`, n.recent ? when(n.received_at) : 'No recent report', state]));
   }
   if (!nodes.children.length) message(nodes, 3, data.policy_unavailable ? 'Node reports unavailable.' : 'No policy nodes.');
  } catch (_) {
   summary.textContent = 'Unable to read cluster status.';
  } finally { clearTimeout(abortTimer); loading = false; }
 }
 panel.querySelector('[data-cluster-refresh]').addEventListener('click', () => refresh(true));
 document.addEventListener('rauth:session-ended', stop);
 globalThis.addEventListener?.('pagehide', stop);
 refresh(); timer = setInterval(refresh, 5000);
}
