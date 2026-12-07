'use strict';
// Braid GUI. Talks only to the local Braid API on this origin.
// All dynamic content is inserted with textContent / createElement: decrypted
// data can be hostile and must never be parsed as HTML.

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];

const STRANDS = {
  'classical-p384': ['Elliptic curve, P-384', 1],
  'lattice-mlkem1024': ['Lattice, ML-KEM-1024', 0],
  'code-hqc256': ['Error-correcting codes, HQC-256', 2],
  'relay-shamir': ['Split across relays', 3],
  'passphrase-argon2id': ['Password, Argon2id', 4],
  'device': ['This device', 3],
  'split-custody': ['Split custody', 3],
};
const THREADS = ['#7d98d8', '#d9b23a', '#d0607a', '#4fb0a3', '#b9c4ca'];

const state = { token: null, status: null, view: 'encrypt', contacts: [], encKind: 'text',
                encFiles: [], decFiles: [] };

// ---------------------------------------------------------------- helpers
function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v;
    else if (k === 'text') n.textContent = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) n.append(k);
  return n;
}
function svgEl(tag, attrs = {}) {
  const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  return n;
}
function toast(msg, bad = false) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (bad ? ' bad' : '');
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, bad ? 6000 : 3000);
}
function bytesLabel(n) {
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1048576).toFixed(1) + ' MB';
}
function b64uJson(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = '';
  for (let i = 0; i < bytes.length; i += 8192) bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function fromB64uJson(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(s + '='.repeat((4 - s.length % 4) % 4));
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0))));
}
function b64ToBytes(s) { return Uint8Array.from(atob(s), c => c.charCodeAt(0)); }
function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
async function busy(btn, label, fn) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = label;
  try { return await fn(); }
  catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = old; }
}

// ---------------------------------------------------------------- API
class ApiError extends Error {}
async function api(method, path, body, opt = {}) {
  const headers = { Authorization: 'Bearer ' + state.token };
  let payload;
  if (opt.raw !== undefined) {
    payload = opt.raw;
    headers['Content-Type'] = 'application/octet-stream';
    if (opt.options) headers['X-Braid-Options'] = b64uJson(opt.options);
  } else if (body !== undefined) {
    payload = JSON.stringify(body);
    headers['Content-Type'] = 'application/json';
  }
  const res = await fetch(path, { method, headers, body: payload, credentials: 'omit', cache: 'no-store' });
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch (_) { /* not JSON */ }
    if (res.status === 423) { await refresh(); msg = 'Braid locked itself. Unlock to continue.'; }
    if (res.status === 401) { tokenRejected(); }
    throw new ApiError(msg);
  }
  if (opt.binary) return { blob: await res.blob(), headers: res.headers };
  return res.json();
}

// ---------------------------------------------------------------- routing
function tokenRejected() {
  sessionStorage.removeItem('braid-token');
  $('#gate-missing').hidden = !!state.token;
  $('#gate-expired').hidden = !state.token;
  state.token = null;
  showGate('v-token');
}
function takeToken(text) {
  const m = String(text).match(/token=([\w-]+)/) || String(text).trim().match(/^([\w-]{20,})$/);
  if (!m) return false;
  sessionStorage.setItem('braid-token', m[1]);
  state.token = m[1];
  return true;
}
function showGate(id) {
  $$('main > section').forEach(s => { s.hidden = s.id !== id; });
  $('#tabs').hidden = true;
  $('#who').hidden = true;
  const f = $('#' + id + ' input');
  if (f) f.focus();
}
function showView(view) {
  state.view = view;
  $$('main > section').forEach(s => { s.hidden = s.id !== 'v-' + view; });
  $$('#tabs button').forEach(b => b.classList.toggle('on', b.dataset.view === view));
  $('#tabs').hidden = false;
  $('#who').hidden = false;
  if (view === 'contacts' || view === 'encrypt') loadContacts();
  if (view === 'me') renderMe();
}
async function refresh() {
  state.status = await fetch('/v1/status', { headers: { Authorization: 'Bearer ' + state.token } })
    .then(r => (r.ok ? r.json() : Promise.reject(r)))
    .catch(() => null);
  if (!state.status) return tokenRejected();
  if (!state.status.has_identity) return showGate('v-create');
  if (!state.status.unlocked) return showGate('v-unlock');
  $('#who-name').textContent = state.status.identity.name;
  if (!state.modeSet && state.status.default_mode) {
    const r = $(`input[name="enc-mode"][value="${state.status.default_mode}"]`);
    if (r) r.checked = true;
    state.modeSet = true;
  }
  showView(state.view);
}

// ---------------------------------------------------------------- braid drawing
function strandsOf(info) {
  const set = new Set();
  const add = r => (r.strands || r.factors || []).forEach(s => set.add(typeof s === 'string' ? s : s.strand));
  if (info.recipients && Array.isArray(info.recipients)) info.recipients.forEach(add);
  else add(info);
  return [...set];
}
function braidPanel(strands, title, sub) {
  const panel = el('div', { class: 'braid-panel' }, el('h3', { text: title }), el('p', { text: sub }));
  const W = 220, H = 110, mid = H / 2, amp = 30, period = 110;
  const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, class: 'braid', role: 'img',
    'aria-label': 'Strands protecting this item: ' + strands.map(s => (STRANDS[s] || [s])[0]).join(', ') });
  const n = Math.max(strands.length, 1);
  strands.forEach((s, i) => {
    const phase = (2 * Math.PI * i) / n;
    let d = '';
    for (let x = 6; x <= W - 6; x += 3) {
      const y = mid + amp * Math.sin((2 * Math.PI * x) / period + phase) * (n === 1 ? 0.5 : 1);
      d += (x === 6 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1) + ' ';
    }
    const color = THREADS[(STRANDS[s] || [0, 4])[1]];
    svg.append(svgEl('path', { d, class: 'shadow' }));
    const p = svgEl('path', { d, stroke: color, class: 'draw' });
    p.style.setProperty('--len', '420');
    p.style.animationDelay = (i * 0.12) + 's';
    svg.append(p);
  });
  panel.append(svg);
  const legend = el('ul', { class: 'legend' });
  strands.forEach(s => {
    const [label, t] = STRANDS[s] || [s, 4];
    legend.append(el('li', {}, el('i', { class: 't' + t }), el('span', { text: label })));
  });
  panel.append(legend);
  return panel;
}
function modeNote(mode) {
  return mode === 'fast' ? '. Fast signature' : mode === 'normal' ? '. Normal signature' : '. Not signed';
}
function verdict(info) {
  if (info.verified) {
    const who = info.sender === 'me' ? 'you' : info.sender;
    const how = info.mode === 'fast'
      ? ' Fast signature: classical and post-quantum, without the hash-based backup.'
      : ' Normal signature: all three algorithms, the strongest setting.';
    return el('div', { class: 'verdict ok' }, el('span', {}, el('b', { text: `Signed by ${who}.` }),
      ' The signature checks out, and the content has not been changed.' + how));
  }
  const box = el('div', { class: 'verdict warn' });
  box.append(el('span', { text: (info.warnings || []).join(' ') || 'Sender not verified.' }));
  return box;
}

// ---------------------------------------------------------------- encrypt
function setEncKind(kind) {
  state.encKind = kind;
  $$('#enc-kind button').forEach(b => b.classList.toggle('on', b.dataset.kind === kind));
  $('#enc-text').hidden = kind !== 'text';
  $('#enc-json').hidden = kind !== 'json';
  $('#enc-drop').hidden = kind !== 'file';
}
function renderFileList(list, files) {
  list.replaceChildren(...files.map(f => el('li', {}, el('span', { text: f.name }), el('span', { text: bytesLabel(f.size) }))));
}
function wireDrop(zone, input, picker, key, list) {
  const take = files => { state[key] = [...files]; renderFileList(list, state[key]); };
  picker.addEventListener('click', () => input.click());
  input.addEventListener('change', () => take(input.files));
  zone.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('over'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('over'));
  zone.addEventListener('drop', e => { e.preventDefault(); zone.classList.remove('over'); take(e.dataTransfer.files); });
}
function encOptions() {
  const to = $$('#enc-contacts input:checked').map(i => i.value);
  const usePass = $('#enc-usepass').checked;
  const passphrase = usePass ? $('#enc-pass').value : null;
  if (usePass && passphrase.length < 8) throw new Error('The password must be at least 8 characters.');
  const include_self = $('#enc-self').checked;
  if (!to.length && !include_self && !usePass) throw new Error('Choose who can open it: yourself, a contact, or a password.');
  const sign = $('#enc-sign').checked;
  const mode = ($('input[name="enc-mode"]:checked') || {}).value || 'normal';
  return { to, include_self, passphrase, sign, mode };
}
function whoCanOpen(o) {
  const names = [...(o.include_self ? ['you'] : []), ...o.to];
  if (o.passphrase) names.push('anyone with the password');
  return names.length > 1 ? names.slice(0, -1).join(', ') + ' and ' + names.at(-1) : names[0];
}
async function doEncrypt() {
  const o = encOptions();
  const out = $('#enc-result');
  if (state.encKind === 'file') {
    if (!state.encFiles.length) throw new Error('Choose at least one file.');
    const items = [];
    let info;
    for (const f of state.encFiles) {
      const r = await api('POST', '/v1/encrypt/file', undefined,
        { raw: f, options: { ...o, name: f.name, mime: f.type || null }, binary: true });
      info = fromB64uJson(r.headers.get('X-Braid-Info'));
      items.push({ name: f.name + '.brd', blob: r.blob });
    }
    const listEl = el('ul', { class: 'dl-list' }, ...items.map(it => el('li', {},
      el('div', {}, el('div', { text: it.name }), el('div', { class: 'meta', text: bytesLabel(it.blob.size) })),
      el('button', { text: 'Download', onclick: () => download(it.blob, it.name) }))));
    out.replaceChildren(
      braidPanel(strandsOf(info), 'Encrypted', `${items.length} file${items.length > 1 ? 's' : ''}${modeNote(info.signature_mode)}`),
      el('div', { class: 'result-body' },
        el('h3', { text: `Only ${whoCanOpen(o)} can open ${items.length > 1 ? 'these' : 'this'}.` }),
        el('p', { class: 'hint', text: 'File names and types are encrypted too. Send the .brd files any way you like.' }),
        listEl));
    if (items.length === 1) download(items[0].blob, items[0].name);
  } else {
    let body;
    if (state.encKind === 'json') {
      let value;
      try { value = JSON.parse($('#enc-json').value); } catch (e) { throw new Error('That is not valid JSON: ' + e.message); }
      body = { kind: 'json', json: value };
    } else {
      const text = $('#enc-text').value;
      if (!text) throw new Error('Type or paste something to encrypt.');
      body = { kind: 'text', text };
    }
    const r = await api('POST', '/v1/encrypt', { ...body, ...o, armor: true });
    const pre = el('pre', { class: 'out', text: r.armored });
    out.replaceChildren(
      braidPanel(strandsOf(r.info), 'Encrypted', `${bytesLabel(r.armored.length)} of text, safe to paste anywhere${modeNote(r.info.signature_mode)}`),
      el('div', { class: 'result-body' },
        el('h3', { text: `Only ${whoCanOpen(o)} can open this.` }),
        pre,
        el('div', { class: 'actions' },
          el('button', { class: 'primary', text: 'Copy', onclick: async () => { await navigator.clipboard.writeText(r.armored); toast('Copied'); } }),
          el('button', { text: 'Download as file', onclick: () => download(new Blob([r.armored], { type: 'text/plain' }), 'message.braid.txt') }))));
  }
  out.hidden = false;
  out.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'nearest' });
}

// ---------------------------------------------------------------- decrypt
async function doDecrypt() {
  const passphrase = $('#dec-pass').value || null;
  const out = $('#dec-result');
  if (state.decFiles.length) {
    const rows = [];
    let last;
    for (const f of state.decFiles) {
      try {
        const r = await api('POST', '/v1/decrypt/file', undefined, { raw: f, options: { passphrase }, binary: true });
        const info = fromB64uJson(r.headers.get('X-Braid-Info'));
        last = info;
        const name = info.name || f.name.replace(/\.brd$/i, '') || 'decrypted';
        rows.push(el('li', {},
          el('div', {}, el('div', { text: name }),
            el('div', { class: 'meta', text: `${bytesLabel(info.size)}. ` + (info.verified ? `Signed by ${info.sender === 'me' ? 'you' : info.sender}, verified.` : 'Sender not verified.') })),
          el('button', { text: 'Save', onclick: () => download(r.blob, name) })));
      } catch (e) {
        rows.push(el('li', {}, el('div', {}, el('div', { text: f.name }), el('div', { class: 'meta err', text: e.message }))));
      }
    }
    out.replaceChildren(
      last ? braidPanel(last.strands, 'Decrypted', `${last.cipher}`) : braidPanel([], 'Not opened', 'No file could be opened'),
      el('div', { class: 'result-body' }, el('h3', { text: 'Files' }), el('ul', { class: 'dl-list' }, ...rows)));
  } else {
    const armored = $('#dec-text').value.trim();
    if (!armored) throw new Error('Paste a Braid message, or drop a .brd file.');
    const r = await api('POST', '/v1/decrypt', { armored, passphrase });
    const body = el('div', { class: 'result-body' }, verdict(r));
    if (r.kind === 'text') {
      body.append(el('pre', { class: 'out plain', text: r.text }),
        el('div', { class: 'actions' }, el('button', { text: 'Copy text', onclick: async () => { await navigator.clipboard.writeText(r.text); toast('Copied'); } })));
    } else if (r.kind === 'json') {
      body.append(el('pre', { class: 'out', text: JSON.stringify(r.json, null, 2) }));
    } else {
      const name = r.name || 'decrypted.bin';
      const blob = new Blob([b64ToBytes(r.data_b64)], { type: 'application/octet-stream' });
      body.append(el('ul', { class: 'dl-list' }, el('li', {},
        el('div', {}, el('div', { text: name }), el('div', { class: 'meta', text: bytesLabel(blob.size) })),
        el('button', { class: 'primary', text: 'Save', onclick: () => download(blob, name) }))));
    }
    out.replaceChildren(braidPanel(r.strands, 'Decrypted', r.opened_with === 'passphrase' ? 'Opened with the password' : 'Opened with your key'), body);
  }
  out.hidden = false;
}

// ---------------------------------------------------------------- contacts
async function loadContacts() {
  try { state.contacts = (await api('GET', '/v1/contacts')).contacts; } catch (_) { return; }
  const list = $('#contact-list');
  list.replaceChildren(...state.contacts.map(c => el('li', {},
    el('span', { class: 'cname', text: c.name }),
    el('span', { class: 'cfp', text: c.fingerprint.match(/.{1,4}/g).join(' ') }),
    el('button', { class: 'danger quiet', text: 'Remove', onclick: async () => {
      if (!confirm(`Remove ${c.name}? You will need their key and fingerprint again to send them anything.`)) return;
      try { await api('DELETE', '/v1/contacts/' + encodeURIComponent(c.name)); toast(`Removed ${c.name}`); loadContacts(); }
      catch (e) { toast(e.message, true); }
    } }))));
  $('#contact-empty').hidden = state.contacts.length > 0;
  const picks = $('#enc-contacts');
  const checked = new Set($$('input:checked', picks).map(i => i.value));
  picks.replaceChildren(...state.contacts.map(c => el('label', { class: 'row' },
    Object.assign(el('input', { type: 'checkbox', value: c.name }), { checked: checked.has(c.name) }),
    el('span', {}, c.name, el('small', { text: c.fingerprint.slice(0, 8) })))));
  $('#enc-nocontacts').hidden = state.contacts.length > 0;
}

// ---------------------------------------------------------------- me
function renderMe() {
  const id = state.status.identity;
  $('#me-name').textContent = id.name;
  $('#me-fp').textContent = id.fingerprint_display;
  $('#me-tier').textContent = id.tier === 'high'
    ? 'Protection: high. Messages to you are braided from three independent kinds of maths.'
    : 'Protection: standard. Messages to you are braided from two independent kinds of maths.';
}

// ---------------------------------------------------------------- wiring
function wire() {
  $$('#tabs button').forEach(b => b.addEventListener('click', () => showView(b.dataset.view)));
  $$('[data-goto]').forEach(b => b.addEventListener('click', () => showView(b.dataset.goto)));
  $$('#enc-kind button').forEach(b => b.addEventListener('click', () => setEncKind(b.dataset.kind)));
  $('#enc-sign').addEventListener('change', e => { $('#enc-mode').disabled = !e.target.checked; });
  $('#enc-usepass').addEventListener('change', e => { $('#enc-pass').hidden = !e.target.checked; if (e.target.checked) $('#enc-pass').focus(); });
  wireDrop($('#enc-drop'), $('#enc-files'), $('#enc-pick'), 'encFiles', $('#enc-filelist'));
  wireDrop($('#dec-drop'), $('#dec-files'), $('#dec-pick'), 'decFiles', $('#dec-filelist'));
  $('#dec-text').addEventListener('input', () => { if (state.decFiles.length) { state.decFiles = []; renderFileList($('#dec-filelist'), []); } });

  $('#btn-encrypt').addEventListener('click', e => busy(e.target, 'Encrypting…', doEncrypt));
  $('#btn-decrypt').addEventListener('click', e => busy(e.target, 'Decrypting…', doDecrypt));
  $('#btn-lock').addEventListener('click', async () => { await api('POST', '/v1/lock', {}); state.view = 'encrypt'; refresh(); });

  $('#f-create').addEventListener('submit', e => {
    e.preventDefault();
    const f = new FormData(e.target);
    if (f.get('passphrase') !== f.get('passphrase2')) return toast('The passphrases do not match.', true);
    busy(e.submitter, 'Creating keys…', async () => {
      await api('POST', '/v1/identity', { name: f.get('name'), passphrase: f.get('passphrase'), tier: f.get('tier') });
      e.target.reset();
      toast('Your key is ready');
      await refresh();
    });
  });
  $('#f-unlock').addEventListener('submit', e => {
    e.preventDefault();
    const input = e.target.passphrase;
    busy(e.submitter, 'Unlocking…', async () => {
      await api('POST', '/v1/unlock', { passphrase: input.value });
      input.value = '';
      await refresh();
    });
  });
  $('#contact-file').addEventListener('change', async e => {
    const f = e.target.files[0];
    if (f) $('#f-contact').bundle.value = await f.text();
  });
  $('#f-contact').addEventListener('submit', e => {
    e.preventDefault();
    const f = new FormData(e.target);
    busy(e.submitter, 'Checking…', async () => {
      const c = await api('POST', '/v1/contacts', { name: f.get('name'), bundle: f.get('bundle'), fingerprint: f.get('fingerprint') });
      e.target.reset();
      toast(`Added ${c.name}`);
      loadContacts();
    });
  });
  $('#btn-bundle-dl').addEventListener('click', async () => {
    const r = await api('GET', '/v1/identity/bundle', undefined, { binary: true });
    download(r.blob, state.status.identity.name.replace(/[^\w.-]+/g, '_') + '.bundle');
  });
  $('#btn-bundle-copy').addEventListener('click', async () => {
    const r = await api('GET', '/v1/identity/bundle', undefined, { binary: true });
    await navigator.clipboard.writeText(await r.blob.text());
    toast('Public key copied');
  });
  $('#f-pass').addEventListener('submit', e => {
    e.preventDefault();
    const f = new FormData(e.target);
    busy(e.submitter, 'Changing…', async () => {
      await api('POST', '/v1/passphrase', { old: f.get('old'), new: f.get('new') });
      e.target.reset();
      toast('Passphrase changed');
    });
  });
}

// ---------------------------------------------------------------- boot
(function boot() {
  if (takeToken(location.hash)) {
    history.replaceState(null, '', location.pathname);   // take the token out of the address bar
  }
  state.token = sessionStorage.getItem('braid-token');
  window.addEventListener('hashchange', () => {          // a new link opened in this same tab
    if (takeToken(location.hash)) { history.replaceState(null, '', location.pathname); refresh(); }
  });
  $('#gate-form').addEventListener('submit', e => {
    e.preventDefault();
    if (!takeToken($('#gate-link').value)) { toast('That does not look like a Braid link.'); return; }
    $('#gate-link').value = '';
    refresh();
  });
  wire();
  if (!state.token) return showGate('v-token');
  refresh();
})();
