// The Explorer data: gzip in base64 inside #vf-data (plain JSON in pages from older versions),
// unpacked once here for every view. Pages opened through VulnScope may name where a host's full
// lists can be loaded (<meta name="vulnscope-contacts">, see explorer.js loadFullLists).
//
// The browser's own gzip decoder (DecompressionStream) unpacks it in the background, so a big report
// shows "Unpacking" instead of a frozen tab; no JavaScript library is needed and the page still opens
// offline and straight from disk. The views wait for it: each one starts with
// vfWhenReady(function (D) { ... }), in page order, once the data is there (D is also window.VF_DATA).
// Unpacking stops at VF_LIMIT bytes (1 GB), so a runaway report gets a note instead of exhausting the
// tab. Below that the browser's own text limit can still be lower (Chrome and Edge hold ~512 MB of text,
// Firefox ~1 GB, Safari more); the page then says so and names a browser that can open it.
(function () {
'use strict';
const VF_LIMIT = 1024 * 1024 * 1024;    // unpacked bytes
const SHOW_AFTER_MS = 200;              // small reports open before the loading note would flash up
const queue = [];
let data = null;

const fail = (title, detail) => {
  window.VF_ERROR = title;
  document.documentElement.dataset.vf = 'failed';
  note(title, detail, true);
};
window.vfWhenReady = fn => { if (data) start(fn); else queue.push(fn); };

function start(fn) {
  try { fn(data); } catch (e) {     // one broken view must not stop the others; still reported as uncaught
    if (window.reportError) window.reportError(e); else setTimeout(() => { throw e; });
  }
}

function note(title, detail, error) {
  let el = document.getElementById('vf-loading');
  if (!el) {
    el = document.createElement('div');
    el.id = 'vf-loading';
    el.setAttribute('role', 'status');
    el.innerHTML = '<div class="vf-box"><div class="vf-spin" aria-hidden="true"></div><b></b><p></p></div>';
    document.body.appendChild(el);
  }
  el.classList.toggle('vf-error', !!error);
  if (error) el.setAttribute('role', 'alert');
  el.querySelector('b').textContent = title;
  el.querySelector('p').textContent = detail || '';
  el.hidden = false;
}

function base64Bytes(b64) {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(b64);
  const s = atob(b64), bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return bytes;
}

// gzip in base64 -> text, never more than VF_LIMIT bytes unpacked. The base64 is decoded a few MB at a
// time as the decoder asks for more, so no step holds up the page for long and the packed bytes never
// all exist at once; the text is kept per chunk and joined once.
async function gunzipText(b64) {
  const STEP = 4 << 20;               // base64 characters per piece (a multiple of 4)
  const ds = new DecompressionStream('gzip'), writer = ds.writable.getWriter(), reader = ds.readable.getReader();
  (async () => {
    for (let i = 0; i < b64.length; i += STEP) {
      await writer.ready;
      if (i) await new Promise(r => setTimeout(r));   // let the page draw between pieces
      writer.write(base64Bytes(b64.slice(i, i + STEP))).catch(() => {});
    }
    await writer.close();
  })().catch(e => { writer.abort(e).catch(() => {}); reader.cancel(e).catch(() => {}); });
  const dec = new TextDecoder('utf-8', {fatal: true}), parts = [];
  let total = 0;
  for (;;) {
    const {done, value} = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > VF_LIMIT) {
      reader.cancel().catch(() => {});
      throw Object.assign(new Error('too big'), {tooBig: true});
    }
    parts.push(dec.decode(value, {stream: true}));
  }
  parts.push(dec.decode());
  try { return parts.join(''); } catch (e) {     // RangeError: more text than this browser holds
    throw Object.assign(new Error('too big for this browser'), {browserLimit: true, total});
  }
}

function browserLimit(bytes) {
  fail('This report is too big for this browser.',
       `Its Explorer data unpacks to about ${Math.round(bytes / 1024 / 1024)} MB, more than this browser can hold ` +
       '(Chrome and Edge stop near 512 MB). Try Firefox or Safari, or analyze a shorter time window or fewer sensors.');
}

// ---------------------------------------------------------------- a host's long lists, unpacked when wanted
// Each host's long lists (outside addresses, internal peers, second hops, OT events) sit packed on their
// own in a <script class="vf-host"> and are not part of the data above, so a big report opens for the price
// of its map. Until a host's lists are unpacked, its card in data.focus holds its short fields and
// "~": [outside addresses, internal peers] in the lists. Pages from older versions carry every list in the
// data itself; for them all of this answers at once.
//   vfHost.load(ip)         -> Promise of the host's card with its lists put in (kept from then on)
//   vfHost.lazy(ip)         -> are this host's lists still packed?
//   vfHost.counts(card)     -> [outside addresses, internal peers] in its lists, packed or not
//   vfHost.scan(visit, done)   visit(ip, card with lists) for every host, in order, then done(); nothing is
//                              kept, so a view can index every host's lists without holding them all. With
//                              no packed lists it runs at once, before scan returns.
const packed = new Map(), loading = new Map();
const isLazy = F => !!(F && F['~']);
async function piece(ip) {
  const el = packed.get(ip);
  if (!el) throw new Error('no lists for ' + ip);
  return JSON.parse(await gunzipText(el.textContent.trim()));
}
function loadHost(ip) {
  const F = data.focus && data.focus[ip];
  if (!isLazy(F)) return Promise.resolve(F);
  if (!loading.has(ip)) loading.set(ip, piece(ip).then(p => {
    if (isLazy(F)) { delete F['~']; Object.assign(F, p); }
    const el = packed.get(ip); if (el) { el.textContent = ''; packed.delete(ip); }    // the packed copy is no longer needed
    loading.delete(ip);
    return F;
  }, e => { loading.delete(ip); damaged(); throw e; }));
  return loading.get(ip);
}
async function peek(ip) {
  const F = data.focus[ip];
  if (!isLazy(F)) return F;
  const p = await piece(ip);
  if (!isLazy(F)) return F;                     // opened meanwhile
  const full = Object.assign({}, F, p); delete full['~'];
  return full;
}
const SCAN_AT_ONCE = 4;                         // hosts unpacked side by side
const SCAN_AFTER_MS = 400;                      // the map is drawn first; the views that wait for a scan share one pass
let waiting = null;                             // views that asked for a scan before it started share one pass
async function pass(subs) {
  const hosts = Object.keys(data.focus);
  for (let i = 0; i < hosts.length; i += SCAN_AT_ONCE) {
    const part = hosts.slice(i, i + SCAN_AT_ONCE), cards = await Promise.all(part.map(peek));
    part.forEach((ip, j) => subs.forEach(s => start(() => s.visit(ip, cards[j]))));
    if (i % 64 === 0) await new Promise(r => setTimeout(r));   // let the page draw and answer input
  }
  subs.forEach(s => { if (s.done) start(s.done); });
  document.documentElement.dataset.vfHosts = 'read';      // every host's lists have been read once (for tests)
}
function scan(visit, done) {
  const focus = data.focus || {}, hosts = Object.keys(focus);
  if (!hosts.some(ip => isLazy(focus[ip]))) { hosts.forEach(ip => visit(ip, focus[ip])); if (done) done(); document.documentElement.dataset.vfHosts = 'read'; return; }
  if (!waiting) {
    const subs = waiting = [];
    setTimeout(() => { waiting = null; pass(subs).catch(damaged); }, SCAN_AFTER_MS);
  }
  waiting.push({visit, done});
}
const damaged = () => fail('This Explorer file is damaged.',
  'A host\'s details could not be unpacked. Open the report again from VulnScope, or re-run Analyze.');
// wait(text): the "working" note with this text, until the function it returns is called
const wait = text => { note(text); return () => { const el = document.getElementById('vf-loading'); if (el && !window.VF_ERROR) el.hidden = true; }; };
window.vfHost = {load: loadHost, scan, wait, lazy: ip => isLazy((data.focus || {})[ip]),
  counts: F => F['~'] || [(F.attackers || []).length, (F.peers || []).length]};

async function load() {
  const el = document.getElementById('vf-data');
  if (!el) throw new Error('This page has no Explorer data.');
  let text = el.textContent;
  el.textContent = '';                // the packed copy is no longer needed
  if (el.dataset.encoding === 'gzip-base64') {
    if (typeof DecompressionStream !== 'function') {
      fail('This browser is too old to open the Explorer.',
           'Open this file in Chrome or Edge 80+, Firefox 113+ or Safari 16.4+. The report itself is fine.');
      return;
    }
    const b64 = text.trim();
    text = null;
    try { text = await gunzipText(b64); } catch (e) {
      if (e && e.tooBig) {
        fail('This report is too big to open in a browser tab.',
             `Its Explorer data unpacks to more than ${VF_LIMIT / 1024 ** 3} GB. ` +
             'The reports and CSV files next to it still hold every finding; for the map, analyze a shorter ' +
             'time window or fewer sensors.');
        return;
      }
      if (e && e.browserLimit) { browserLimit(e.total); return; }
      throw new Error('damaged');
    }
  }
  try { data = JSON.parse(text); } catch (e) {
    if (e instanceof RangeError) { browserLimit(text.length); return; }   // out of memory, not damage
    throw new Error('damaged');
  }
  document.querySelectorAll('script.vf-host').forEach(h => packed.set(h.dataset.host, h));
  window.VF_DATA = data;
  document.documentElement.dataset.vf = 'ready';
  const el2 = document.getElementById('vf-loading');
  if (el2) el2.hidden = true;
  while (queue.length) start(queue.shift());
}

document.documentElement.dataset.vf = 'loading';
const timer = setTimeout(() => { if (!data && !window.VF_ERROR) note('Unpacking report data…'); }, SHOW_AFTER_MS);
load().catch(() => fail('This Explorer file is damaged.',
  'Its report data could not be unpacked. Open the report again from VulnScope, or re-run Analyze.'))
  .finally(() => clearTimeout(timer));
})();
