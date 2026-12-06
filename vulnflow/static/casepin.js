// Pin to case: added to explorer.html only when VulnScope sends it for a run of an open case (see
// vulnflow/web/explorer_pin.py). The views ask VSPin for a "Pin to case" button (host panel,
// Investigate) or offer the thing just clicked (Timeline); the pin is posted to the case as JSON.
(() => {
'use strict';
const meta = document.querySelector('meta[name="vulnscope-case"]');
let C; try { C = JSON.parse(meta.content); } catch (_) { return; }
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;'}[c]));
const css = document.createElement('style');
css.textContent = '.vs-pin{margin:10px 0 0}.vs-pin-bar{position:fixed;left:50%;bottom:22px;transform:translateX(-50%);z-index:2000;' +
  'display:flex;gap:10px;align-items:center;max-width:min(640px,92vw);padding:8px 12px;border-radius:8px;' +
  'background:var(--panel,#111a26);color:var(--fg,#e8eef6);border:1px solid var(--line,#2a3a50);box-shadow:0 8px 28px #0007;font-size:13px}' +
  '.vs-pin-bar[hidden]{display:none}.vs-pin-bar .t{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.vs-pin-bar button{margin:0;flex:none}';
document.head.appendChild(css);
let bar = null, timer = 0;
function show(text, item) {   // a toast, or (with an item) an offer to pin it
  if (!bar) { bar = document.createElement('div'); bar.className = 'vs-pin-bar'; bar.setAttribute('role', 'status'); document.body.appendChild(bar); }
  clearTimeout(timer); bar.textContent = ''; bar.hidden = false;
  const t = document.createElement('span'); t.className = 't'; t.textContent = text; bar.appendChild(t);
  if (item) {
    const b = document.createElement('button'); b.type = 'button'; b.textContent = 'Pin to case'; b.onclick = () => send(item); bar.appendChild(b);
    const x = document.createElement('button'); x.type = 'button'; x.textContent = 'Close'; x.onclick = () => { bar.hidden = true; }; bar.appendChild(x);
  }
  timer = setTimeout(() => { bar.hidden = true; }, item ? 12000 : 4000);
}
async function send(item) {
  const why = prompt(`Why pin ${item.value} to ${C.id}? (optional)`, item.why || '');
  if (why === null) return;
  try {
    const r = await fetch(`/cases/${encodeURIComponent(C.id)}/pin.json`, {method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({csrf: C.csrf, kind: item.kind, value: item.value, why, when: item.when || '', source: C.run})});
    const j = await r.json().catch(() => ({}));
    show(r.ok ? (j.added === false ? `Already pinned to ${C.id}` : `Pinned to ${C.id}`) : (j.error || `Could not pin (${r.status}).`));
  } catch (_) { show('Could not reach VulnScope to pin.'); }
}
const iso = t => { const d = new Date(t); return isNaN(d) ? '' : d.toISOString().replace(/\.\d{3}Z$/, 'Z'); };
// the first time an IPS alert with this name was seen, from the Timeline's data
function alertTime(name) {
  const T = (window.VF_DATA || {}).timeline; if (!T || !T.alerts) return '';
  let h = null; for (const a of T.alerts) if (a[3] === name && (h === null || a[0] < h)) h = a[0];
  return h === null ? '' : iso(Date.parse(T.t0) + h * 3600e3);
}
// an Investigate entity as a pin (kind from cases.PIN_KINDS), or null when it can't be pinned
function ofEntity(e) {
  const k = e.key;
  switch (e.type) {
    case 'host': return {kind: 'host', value: k};
    case 'ip': return {kind: 'ip', value: k};
    case 'domain': return {kind: /^[a-z][a-z0-9+.-]*:\/\//i.test(k) ? 'url' : /^[0-9a-f]{32,128}$/i.test(k) ? 'hash' : 'domain', value: k};
    case 'article': return {kind: 'url', value: k};
    case 'cve': return {kind: 'cve', value: k};
    case 'alert': return {kind: 'alert', value: k, when: alertTime(k)};
    case 'idn': case 'key': return {kind: 'identity', value: k};
    case 'call': {
      const f = (((window.VF_DATA || {}).cloud || {}).flagged || [])[+k];
      return f ? {kind: 'alert', value: `AWS ${f.title}: ${f.event} by ${f.identity || '?'} from ${f.ip || f.caller || '?'}`, when: iso(f.ts)} : null;
    }
    default: return null;
  }
}
function button(item) {
  if (!item || !item.value) return '';
  return `<p class="vs-pin"><button type="button" data-vs-pin="${esc(JSON.stringify(item))}" title="Keep this on ${esc(C.id)} as a lead">Pin to case</button></p>`;
}
document.addEventListener('click', ev => {
  const b = ev.target.closest && ev.target.closest('[data-vs-pin]'); if (!b) return;
  let item = null; try { item = JSON.parse(b.dataset.vsPin); } catch (_) { return; }
  send(item);
});
window.VSPin = {
  id: C.id,
  host: ip => button({kind: 'host', value: ip}),
  entity: e => button(ofEntity(e)),
  // the Timeline: offer what was just clicked (kind 'alert' or 'event', with its time)
  offer: (kind, value, when) => show(`${kind === 'alert' ? 'Alert' : 'Event'}: ${value}`, {kind, value, when: iso(when)}),
};
})();
