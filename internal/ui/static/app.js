// STG UI. Vanilla JS, no build step, no external requests.
'use strict';

const VERDICTS = ['allowed', 'blocked', 'warned', 'failed'];
const VMETA = {
  allowed: { label: 'Allowed', icon: '\u2713' },
  blocked: { label: 'Blocked', icon: '\u2715' },
  warned: { label: 'Warned', icon: '!' },
  failed: { label: 'Failed', icon: '?' },
};
const MODES = { hit: 'Hit', preview: 'Preview', crawl: 'Crawl', stream: 'Stream' };

const S = { state: null, catalog: null, live: { running: false, cats: [], log: [], done: 0, total: 0 } };

// ---------- helpers ----------

// h builds DOM without innerHTML: URLs and block-page text are untrusted.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'style') Object.assign(e.style, v);
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k in e && k !== 'list' && k !== 'type') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) {
    if (c == null || c === false) continue;
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return e;
}

async function api(method, path, body) {
  const opt = { method, headers: { 'X-STG': '1' } };
  if (typeof body === 'string') {
    opt.body = body;
    opt.headers['Content-Type'] = 'text/plain';
  } else if (body !== undefined) {
    opt.body = JSON.stringify(body);
    opt.headers['Content-Type'] = 'application/json';
  }
  const r = await fetch(path, opt);
  if (!r.ok) {
    let msg = r.statusText, data = null;
    try { data = await r.clone().json(); msg = data.error || msg; } catch { try { msg = (await r.text()) || msg; } catch { /* keep */ } }
    throw Object.assign(new Error(msg), { status: r.status, data });
  }
  const ct = r.headers.get('Content-Type') || '';
  return ct.includes('json') ? r.json() : r.text();
}

let toastTimer;
function toast(msg, isError) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.className = isError ? 'error' : '';
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, isError ? 7000 : 3000);
}
const oops = (e) => toast(e.message || String(e), true);

// ---------- "what was uploaded" pop-up for the DLP simulation ----------

const DLP_KINDS = [
  ['card', 'Credit cards', 'Credit card numbers',
    'Invented numbers on the test prefixes the card schemes publish (such as 4242 42...). They pass the Luhn checksum that DLP products verify, and are written three ways: spaced, unspaced and dashed.'],
  ['tfn', 'Tax file numbers', 'Australian tax file numbers',
    'Invented 9-digit numbers that pass the tax file number check-digit formula, written spaced and unspaced. They belong to nobody.'],
  ['medicare', 'Medicare numbers', 'Australian Medicare numbers',
    'Invented 10-digit numbers with a valid Medicare check digit, written spaced and unspaced. They belong to nobody.'],
  ['passport', 'Passports', 'Australian passport numbers',
    'Random numbers in Australian passport format: one or two letters and seven digits. The format has no check digit and no test range, so these are random, not provably unissued; they are only sent beside invented names.'],
];
const DLP_METHODS = [
  ['file', 'Text file', 'A text file attached to a multipart form, the way a browser uploads a file.'],
  ['json', 'JSON', 'A JSON request body, the way a web application or API client sends data.'],
  ['form', 'Web form', 'An ordinary URL-encoded web form. A DLP product may treat this as message content, not a file.'],
  ['multipart', 'Multipart form', 'A multipart web form with no file in it. A DLP product may treat this as message content, not a file.'],
];
const SHAPE_NOTES = [
  ['', 'Every number has its label in plain words right beside it (for example "Tax File Number (TFN)"), because DLP rules for these numbers usually only match when such a keyword is next to the number.'],
  ['URL-encoded', 'Sent the way a browser submits an ordinary form: each space becomes "+" and punctuation is percent-encoded, so a label reads Tax+File+Number. Each number is sent under a one-word field name as well, such as TFN. A DLP product may inspect this as message content, under different rules from files.'],
  ['web form (multipart)', 'Sent as a multipart web form with no file in it: field names and values travel as plain text, and the lines starting with "--" separate the fields. A DLP product may inspect this as message content, under different rules from files.'],
  ['file upload', 'Sent as a file attachment in a multipart form, the way a browser uploads a file. The lines starting with "--" separate the parts.'],
];
const fmtSize = (n) => (n < 1024 ? n + ' bytes' : (n / 1024).toFixed(1) + ' KB');

// items: [{name, shape, data, content_type, body}]. ctx (optional) is the
// result the upload belongs to.
function showUploads(title, intro, items, ctx) {
  const dlg = h('dialog', { class: 'modal', 'aria-label': title });
  const meta = h('div', { class: 'dim' });
  const notes = h('ul', { class: 'sent-notes' });
  const pre = h('pre', { class: 'sent', tabIndex: 0 });
  let cur = items[0];
  function show(it) {
    cur = it;
    meta.textContent = 'Sent as ' + it.content_type.split(';')[0] + ' \u00B7 ' + fmtSize(new Blob([it.body]).size) +
      (ctx ? ' \u00B7 to ' + ctx.url : '');
    const lines = DLP_KINDS.filter((k) => (it.data || []).includes(k[0])).map((k) => h('li', null, h('strong', null, k[2] + ': '), k[3]));
    for (const [key, text] of SHAPE_NOTES) if ((it.shape || '').includes(key)) lines.push(h('li', null, text));
    notes.replaceChildren(...lines);
    pre.textContent = it.body;
    pre.scrollTop = 0;
  }
  const pick = items.length > 1
    ? h('select', { 'aria-label': 'Upload to show', onchange: (e) => show(items[e.target.value]) },
      items.map((it, i) => h('option', { value: i }, (i + 1) + '. ' + it.name)))
    : null;
  const copy = h('button', { class: 'btn small', type: 'button', onclick: () => {
    navigator.clipboard.writeText(cur.body).then(() => toast('Copied'), oops);
  } }, 'Copy');
  dlg.append(
    h('div', { class: 'modal-head' }, h('h2', null, title),
      h('button', { class: 'btn small', type: 'button', onclick: () => dlg.close() }, 'Close')),
    h('div', { class: 'modal-body' },
      h('p', null, intro),
      ctx ? h('p', null, badge(ctx.verdict), ' ', ctx.verdict === 'blocked' ? 'This upload was stopped before it reached the site.'
        : ctx.verdict === 'allowed' ? 'This upload reached the site: nothing stopped it.' : 'This upload did not get a clear answer.') : null,
      pick ? h('div', { class: 'field' }, h('label', null, 'Upload'), pick) : (items[0].name ? h('p', null, h('strong', null, items[0].name)) : null),
      notes,
      h('div', { class: 'row sent-bar' }, meta, copy),
      pre));
  dlg.addEventListener('close', () => dlg.remove());
  dlg.addEventListener('click', (e) => { if (e.target === dlg) dlg.close(); });
  document.body.append(dlg);
  show(cur);
  dlg.showModal();
}

const SENT_INTRO = 'Everything below was invented by STG for this test. Nothing was read from this computer.';

function viewSent(r) {
  api('GET', '/api/results/' + r.id + '/sent').then((sent) => {
    showUploads('What was uploaded', SENT_INTRO, [{ ...sent, name: (r.detail || '').replace(/^uploaded synthetic /, '').replace(/, \d+ bytes$/, '') }], r);
  }).catch(oops);
}

function previewDLP(t) {
  const q = [];
  if (t && t.data && t.data.length) q.push('data=' + t.data.join(','));
  if (t && t.methods && t.methods.length) q.push('methods=' + t.methods.join(','));
  api('GET', '/api/sim/dlp/preview' + (q.length ? '?' + q.join('&') : '')).then((items) => {
    showUploads('What the DLP test uploads', SENT_INTRO + ' These are examples: the numbers are different on every run, the shapes are the same. Each upload goes to every target.', items);
  }).catch(oops);
}

// Button icons: inline SVG drawn on a 16px grid, coloured by the button text.
const ICONS = {
  play: ['f', 'M4.5 2.6v10.8l9-5.4z'],
  stop: ['f', 'M3.5 3.5h9v9h-9z'],
  download: ['s', 'M8 2.5v8m0 0 3-3m-3 3-3-3M3 13.5h10'],
  upload: ['s', 'M8 10.500v-8m0 0 3 3m-3-3-3 3M3 13.500h10'],
  report: ['s', 'M4 2h5l3 3v9H4zM9 2v3h3M6 8.500h4M6 11h4'],
  again: ['s', 'M13 8a5 5 0 1 1-1.500-3.550M13 2.500v3h-3'],
  trash: ['s', 'M3 4.500h10M6.500 4.500V3h3v1.500M4.500 4.500l.5 8.500h6l.5-8.500'],
  plus: ['s', 'M8 3v10M3 8h10'],
  check: ['s', 'm3 8.500 3.200 3.200L13 4.800'],
  compare: ['s', 'M3 5.500h10m0 0-2.500-2.500M13 5.500 10.500 8M13 10.500H3m0 0 2.500-2.500M3 10.500 5.500 13'],
};
function icon(name) {
  const NS = 'http://www.w3.org/2000/svg';
  const [kind, d] = ICONS[name];
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', '0 0 16 16');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', 'ico-' + kind);
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', d);
  svg.append(path);
  return svg;
}

function panel(title, ...body) {
  return h('section', { class: 'panel' },
    h('header', { class: 'panel-title' }, h('span', null, title)),
    h('div', { class: 'panel-body' }, body));
}

function badge(v) {
  const m = VMETA[v] || { label: v, icon: '' };
  return h('span', { class: 'badge v-' + v }, h('span', { 'aria-hidden': 'true' }, m.icon), m.label);
}

function pct(n, total) { return total ? Math.round((100 * n) / total) + '%' : '0%'; }

function fmtMs(v) {
  if (!v || v <= 0) return '-';
  if (v >= 10000) return (v / 1000).toFixed(1) + ' s';
  return (v >= 100 ? v.toFixed(0) : v.toFixed(1)) + ' ms';
}
function fmtBytes(n) {
  if (n >= 1 << 20) return (n / (1 << 20)).toFixed(1) + ' MB';
  if (n >= 1 << 10) return (n / (1 << 10)).toFixed(1) + ' KB';
  return (n || 0) + ' B';
}
function fmtTime(s) { return s ? new Date(s).toLocaleString() : '-'; }
function fmtDuration(a, b) {
  if (!a || !b || new Date(b).getFullYear() < 2000) return '-';
  const sec = Math.max(0, (new Date(b) - new Date(a)) / 1000);
  return sec >= 60 ? Math.floor(sec / 60) + 'm ' + Math.round(sec % 60) + 's' : sec.toFixed(1) + 's';
}

// tallyBar draws the verdict split. With `planned`, the unfilled remainder
// shows as empty track so the bar doubles as per-category progress.
function tallyBar(t, remaining) {
  const done = VERDICTS.reduce((a, v) => a + (t[v] || 0), 0);
  const bar = h('div', { class: 'bar', role: 'img', 'aria-label': VERDICTS.map((v) => (t[v] || 0) + ' ' + v).join(', ') });
  for (const v of VERDICTS) {
    if (!t[v]) continue;
    bar.append(h('span', { class: 'seg v-' + v, style: { flexGrow: t[v] }, title: VMETA[v].label + ': ' + t[v] + ' (' + pct(t[v], done) + ')' }));
  }
  if (remaining > 0) bar.append(h('span', { class: 'seg rest', style: { flexGrow: remaining }, title: remaining + ' sites to go' }));
  return bar;
}

function legend() {
  return h('p', { class: 'legend', 'aria-hidden': 'true' },
    VERDICTS.map((v) => h('span', { class: 'key' }, h('i', { class: 'sw v-' + v }), VMETA[v].icon + ' ' + VMETA[v].label)));
}

function tiles(t, extra) {
  const total = VERDICTS.reduce((a, v) => a + (t[v] || 0), 0);
  return h('div', { class: 'tiles' },
    VERDICTS.map((v) => h('div', { class: 'tile v-' + v },
      h('div', { class: 'tile-label' }, h('span', { class: 'ico', 'aria-hidden': 'true' }, VMETA[v].icon), VMETA[v].label),
      h('div', { class: 'tile-num' }, t[v] || 0),
      h('div', { class: 'tile-sub' }, pct(t[v] || 0, total) + ' of requests'))),
    extra);
}

function download(name, text, type) {
  const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: type || 'text/plain' })), download: name });
  document.body.append(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
}

function pickFile(accept) {
  return new Promise((resolve) => {
    const inp = h('input', { type: 'file', accept });
    inp.addEventListener('change', async () => resolve(inp.files[0] ? await inp.files[0].text() : null));
    inp.click();
  });
}

// ---------- theme ----------

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  for (const b of document.querySelectorAll('[data-set-theme]')) b.setAttribute('aria-pressed', String(b.dataset.setTheme === theme));
}
for (const b of document.querySelectorAll('[data-set-theme]')) {
  b.addEventListener('click', () => {
    applyTheme(b.dataset.setTheme); // instant; safe mid-campaign (CSS only)
    api('PUT', '/api/theme', { theme: b.dataset.setTheme }).catch(oops);
  });
}

// ---------- campaign builder ----------

const DRAFT_KEY = 'stg.campaign';
let draft = null;

function loadDraft() {
  if (draft) return draft;
  try { draft = JSON.parse(localStorage.getItem(DRAFT_KEY)); } catch { draft = null; }
  if (draft && (!draft.preview || !draft.crawl || !draft.stream || !draft.stream.display || !draft.tabs)) draft = null;
  if (draft && !draft.retry) draft.retry = structuredClone(S.state.defaults.retry); // from an older version
  if (!draft || !draft.hit) draft = { ...structuredClone(S.state.defaults), name: '', categories: S.catalog.categories.map((c) => ({ id: c.id })) };
  return draft;
}
function saveDraft() { localStorage.setItem(DRAFT_KEY, JSON.stringify(draft)); }

// The campaign sent to the server: only categories that still exist.
function draftCampaign() {
  const known = new Set(S.catalog.categories.map((c) => c.id));
  const c = structuredClone(draft);
  c.categories = (c.categories || []).filter((s) => known.has(s.id)).map((s) => {
    const out = { id: s.id };
    if (s.count > 0) out.count = s.count;
    if (s.expect) out.expect = s.expect;
    if (s.mode) out.mode = s.mode;
    return out;
  });
  c.security_tests = (c.security_tests || []).map((t) => {
    const out = { type: t.type };
    if (t.expect) out.expect = t.expect;
    if (t.targets && t.targets.length) out.targets = t.targets;
    if (t.ports) out.ports = t.ports;
    if (t.count > 0) out.count = t.count;
    if (t.interval) out.interval = t.interval;
    if (t.type === 'dlp' && t.data && t.data.length) out.data = t.data;
    if (t.type === 'dlp' && t.methods && t.methods.length) out.methods = t.methods;
    return out;
  });
  if (!c.continuous) c.duration = '0s';
  return c;
}

function viewCampaign() {
  const d = loadDraft();
  const can = new Set(S.state.modes);
  const sel = new Map((d.categories || []).map((s) => [s.id, s]));
  const setSel = () => { d.categories = S.catalog.categories.filter((c) => sel.has(c.id)).map((c) => sel.get(c.id)); saveDraft(); updateCount(); };

  const countEl = h('span', { class: 'dim' });
  function updateCount() {
    let n = 0;
    for (const c of S.catalog.categories) {
      const s = sel.get(c.id);
      if (s) n += s.count > 0 ? s.count : c.urls.length;
    }
    const sims = (d.security_tests || []).length;
    countEl.textContent = sel.size + ' categories, ' + n + ' requests' + (d.continuous ? ' per pass' : '') + (sims ? ', ' + sims + ' simulation' + (sims > 1 ? 's' : '') : '');
  }

  const field = (label, input) => h('div', { class: 'field' }, h('label', null, label), input);
  const bind = (obj, key, attrs, parse) => h('input', {
    ...attrs, value: obj[key] ?? '',
    oninput: (e) => { obj[key] = parse ? parse(e.target.value) : e.target.value; saveDraft(); },
  });

  if (d.duration === '0s') d.duration = '';
  const durationEl = bind(d, 'duration', { type: 'text', placeholder: 'never (e.g. 30m, 2h)', disabled: !d.continuous });
  const modeRadios = h('div', { class: 'radios' }, Object.entries(MODES).map(([m, label]) =>
    h('label', { class: 'check' + (can.has(m) ? '' : ' off'), title: can.has(m) ? '' : 'Needs an installed browser' },
      h('input', { type: 'radio', name: 'mode', value: m, checked: d.mode === m, disabled: !can.has(m), onchange: () => { d.mode = m; saveDraft(); } }),
      label)));

  const settings = panel('Campaign',
    h('div', { class: 'stack' },
      h('div', { class: 'fields' },
        field('Name', bind(d, 'name', { type: 'text', placeholder: 'e.g. Agent on - baseline' })),
        field('Mode', modeRadios),
        field('On a warning page', h('select', { onchange: (e) => { d.warning_action = e.target.value; saveDraft(); } },
          h('option', { value: 'stop', selected: d.warning_action !== 'proceed' }, 'Stop (record warned)'),
          h('option', { value: 'proceed', selected: d.warning_action === 'proceed' }, 'Proceed (browser modes)')))),
      h('div', { class: 'fields' },
        field('Hit mode: requests at once', bind(d.hit, 'concurrency', { type: 'number', min: 1, max: 64 }, Number)),
        field('Pace (gap between requests)', bind(d.hit, 'pace', { type: 'text', placeholder: '250ms' })),
        field('Timeout', bind(d.hit, 'timeout', { type: 'text', placeholder: '15s' })),
        field('Retry HTTP errors (403, 429, 5xx)', bind(d.retry, 'count', { type: 'number', min: 0, max: 5, title: 'Extra tries when a site answers with an HTTP error. 0 = never retry. Blocks and warnings are never retried.' }, Number)),
        field('Wait before a retry', bind(d.retry, 'delay', { type: 'text', placeholder: '2s' })),
        field('URL order', h('label', { class: 'check' },
          h('input', { type: 'checkbox', checked: !!d.random, onchange: (e) => { d.random = e.target.checked; saveDraft(); } }), 'Pick at random')),
        field('Continuous traffic', h('label', { class: 'check', title: 'Repeat the whole list, pass after pass, to keep traffic flowing' },
          h('input', { type: 'checkbox', checked: !!d.continuous, onchange: (e) => { d.continuous = e.target.checked; saveDraft(); updateCount(); durationEl.disabled = !d.continuous; } }), 'Loop until stopped')),
        field('Continuous: stop after', durationEl)),
      can.has('preview') ? h('div', { class: 'fields' },
        field('Browser display', h('select', { onchange: (e) => { d.preview.display = e.target.value; saveDraft(); } },
          h('option', { value: 'screencast', selected: d.preview.display !== 'window' }, 'Hidden, live thumbnail'),
          h('option', { value: 'window', selected: d.preview.display === 'window' }, 'Visible browser window'))),
        field('Browser tabs at once', bind(d, 'tabs', { type: 'number', min: 1, max: S.state.max_tabs || 4, title: 'Preview and Crawl pages open side by side as tabs of one browser window' }, Number)),
        field('With several tabs', h('select', { title: 'How the tabs share the work', onchange: (e) => { d.tab_split = e.target.value; saveDraft(); } },
          h('option', { value: 'url', selected: d.tab_split !== 'category' }, 'Share one category'),
          h('option', { value: 'category', selected: d.tab_split === 'category' }, 'One category each'))),
        field('Preview: time on each page', bind(d.preview, 'dwell', { type: 'text', placeholder: '2s' })),
        field('Crawl: links to follow per site', bind(d.crawl, 'depth', { type: 'number', min: 0, max: 10 }, Number)),
        field('Crawl: time on each page', bind(d.crawl, 'dwell', { type: 'text', placeholder: '3s' })),
        field('Page load timeout', bind(d.crawl, 'load_timeout', { type: 'text', placeholder: '15s' })),
        field('Stream: play each for', bind(d.stream, 'hold', { type: 'text', placeholder: '30s' })),
        field('Stream: browser', h('select', { onchange: (e) => { d.stream.display = e.target.value; saveDraft(); } },
          h('option', { value: 'window', selected: d.stream.display !== 'screencast' }, 'Visible window'),
          h('option', { value: 'screencast', selected: d.stream.display === 'screencast' }, 'Hidden, live thumbnail'))))
        : h('div', { class: 'dim' }, 'Preview and Crawl need Chrome, Chromium or Edge. ' + (S.state.browser.error || '')),
      h('div', { class: 'dim' }, 'Hit: fast plain requests, many at once. Preview: load each page in the real browser. Crawl: load, wait, then click through same-site links. Stream: open a page that plays video or audio, check it really plays, and keep it playing. Preview and Crawl use as many tabs as you set, either all working down the same category together or each taking a category of its own; Stream plays one at a time.')));

  const rows = S.catalog.categories.map((c) => {
    const cur = () => sel.get(c.id);
    const on = h('input', {
      type: 'checkbox', checked: sel.has(c.id), 'aria-label': 'Include ' + c.name,
      onchange: (e) => { if (e.target.checked) sel.set(c.id, { id: c.id }); else sel.delete(c.id); sync(); setSel(); },
    });
    const count = h('input', { type: 'number', min: 1, max: 500, placeholder: 'all ' + c.urls.length, oninput: (e) => { if (cur()) { cur().count = Number(e.target.value) || 0; setSel(); } } });
    const expect = h('select', { onchange: (e) => { if (cur()) { cur().expect = e.target.value; setSel(); } } },
      h('option', { value: '' }, 'No expectation'), VERDICTS.map((v) => h('option', { value: v }, VMETA[v].label)));
    const mode = h('select', { onchange: (e) => { if (cur()) { cur().mode = e.target.value; setSel(); } } },
      h('option', { value: '' }, 'Campaign default'), Object.entries(MODES).map(([m, l]) => h('option', { value: m, disabled: !can.has(m) }, l)));
    function sync() {
      const s = cur();
      on.checked = !!s;
      for (const el of [count, expect, mode]) el.disabled = !s;
      count.value = s && s.count > 0 ? s.count : '';
      expect.value = (s && s.expect) || '';
      mode.value = (s && s.mode) || '';
    }
    sync();
    return { sync, tr: h('tr', null,
      h('td', null, h('label', { class: 'check' }, on, h('strong', null, c.name))),
      h('td', { class: 'dim' }, (c.fortiguard || []).join(', ')),
      h('td', { class: 'n' }, c.urls.length),
      h('td', null, count), h('td', null, expect), h('td', null, mode)) };
  });
  const all = (onOff) => { for (const c of S.catalog.categories) { if (onOff && !sel.has(c.id)) sel.set(c.id, { id: c.id }); if (!onOff) sel.delete(c.id); } rows.forEach((r) => r.sync()); setSel(); };

  const cats = panel('Categories',
    h('div', { class: 'row spread', style: { marginBottom: '10px' } },
      h('div', { class: 'row' },
        h('button', { class: 'btn small', type: 'button', onclick: () => all(true) }, 'Select all'),
        h('button', { class: 'btn small', type: 'button', onclick: () => all(false) }, 'Select none')),
      countEl),
    h('div', { class: 'scroll' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Category'), h('th', null, 'FortiGuard categories'), h('th', { class: 'n' }, 'URLs'),
        h('th', null, 'Requests'), h('th', null, 'Expected verdict'), h('th', null, 'Mode'))),
      h('tbody', null, rows.map((r) => r.tr)))));
  updateCount();

  // Security simulations: all off until ticked.
  d.security_tests = d.security_tests || [];
  const list = (v) => v.split(/[\s,]+/).filter(Boolean);
  const SIMS = [
    { type: 'dlp', name: 'DLP upload', what: 'Uploads made-up numbers of the kinds ticked below to dlptest.com, a public DLP test site that discards them, over HTTPS and HTTP. Each kind goes up on its own by each method ticked below, then together, so the results show which DLP rule caught what and how it was sent. Every number has its plain-word label beside it. Never reads a file from this computer.',
      targets: 'dlptest.com, or your own URL', opts: [['count', 'Uploads', 'number', 'all']], data: true },
    { type: 'eicar', name: 'Anti-malware test file', what: 'Downloads harmless industry test files: EICAR plain and zipped, over HTTP and HTTPS, and the two AMTSO test programs. Kept in memory only, never run.',
      targets: 'Public EICAR and AMTSO test files', opts: [] },
    { type: 'portscan', name: 'Port scan', what: 'Ordinary TCP connections to hosts you enter, rate limited. Asks you to confirm on every run.',
      targets: 'Required: a host you may scan', required: true, opts: [['ports', 'Ports', 'text', '22,80,443']] },
    { type: 'beacon', name: 'Beaconing', what: 'Small, regular check-ins to one address, the traffic pattern of malware calling home. Uses a public echo service unless you give your own URL.',
      targets: 'httpbin.org, or your own URL', opts: [['count', 'Check-ins', 'number', '12'], ['interval', 'Every', 'text', '5s']] },
    { type: 'dns', name: 'DNS lookups', what: 'Looks up long random names under a domain you control, like DNS tunnelling. Needs your own domain; ordinary site lookups are already covered by the categories above.',
      targets: 'DNS test domain from Settings', opts: [['count', 'Lookups', 'number', '20']] },
  ];
  const simRows = SIMS.map((m) => {
    const get = () => d.security_tests.find((t) => t.type === m.type);
    const inputs = [];
    const mk = (attrs, read, write) => {
      const el = h('input', { ...attrs, oninput: (e) => { const t = get(); if (t) { write(t, e.target.value); saveDraft(); } } });
      inputs.push({ el, read });
      return el;
    };
    const on = h('input', { type: 'checkbox', 'aria-label': 'Include ' + m.name, onchange: (e) => {
      d.security_tests = d.security_tests.filter((t) => t.type !== m.type);
      if (e.target.checked) d.security_tests.push({ type: m.type });
      saveDraft(); sync(); updateCount();
    } });
    const targets = mk({ type: 'text', placeholder: m.targets, 'aria-label': m.name + ' targets' }, (t) => (t.targets || []).join(', '), (t, v) => { t.targets = list(v); });
    const opts = m.opts.map(([key, label, type, ph]) => h('div', { class: 'field mini' }, h('label', null, label),
      mk({ type, placeholder: ph, min: type === 'number' ? 1 : null }, (t) => t[key] || '', (t, v) => { t[key] = type === 'number' ? Number(v) || 0 : v; })));
    const expect = h('select', { 'aria-label': m.name + ' expected verdict', onchange: (e) => { const t = get(); if (t) { t.expect = e.target.value; saveDraft(); } } },
      h('option', { value: '' }, 'No expectation'), VERDICTS.map((v) => h('option', { value: v }, VMETA[v].label)));
    // DLP only: which kinds of number to upload, and how. No list means all.
    const pickers = (key, all, word) => {
      const boxes = all.map(([k, label, tip]) => {
        const box = h('input', { type: 'checkbox', 'aria-label': word + ' ' + label, onchange: () => {
          const t = get();
          if (!t) return;
          const picked = boxes.filter((b) => b.box.checked).map((b) => b.key);
          if (!picked.length) { box.checked = true; toast('Keep at least one ticked.', true); return; }
          if (picked.length === all.length) delete t[key]; else t[key] = picked;
          saveDraft(); updateCount();
        } });
        return { key: k, box, el: h('label', { class: 'check', title: tip || null }, box, label) };
      });
      boxes.sync = (t) => { for (const b of boxes) { b.box.disabled = !t; b.box.checked = !t || !t[key] || !t[key].length || t[key].includes(b.key); b.el.classList.toggle('off', !t); } };
      return boxes;
    };
    const kindBoxes = m.data ? pickers('data', DLP_KINDS, 'Upload') : null;
    const methodBoxes = m.data ? pickers('methods', DLP_METHODS, 'Send as') : null;
    const preview = !m.data ? null : h('button', { class: 'btn small', type: 'button', onclick: () => previewDLP(get()) }, 'Show what is sent');
    const extra = !m.data ? null : h('div', { class: 'simdata' },
      h('div', { class: 'row' }, h('span', { class: 'dim simlabel' }, 'Data'), kindBoxes.map((k) => k.el)),
      h('div', { class: 'row' }, h('span', { class: 'dim simlabel' }, 'Sent as'), methodBoxes.map((k) => k.el)),
      h('div', { class: 'row' }, preview));
    function sync() {
      const t = get();
      on.checked = !!t;
      if (kindBoxes) { kindBoxes.sync(t); methodBoxes.sync(t); }
      for (const i of inputs) { i.el.disabled = !t; i.el.value = t ? i.read(t) : ''; }
      expect.disabled = !t;
      expect.value = (t && t.expect) || '';
    }
    sync();
    return h('tr', null,
      h('td', { class: 'top' }, h('label', { class: 'check' }, on, h('strong', null, m.name)), h('div', { class: 'dim simwhat' }, m.what), extra),
      h('td', { class: 'top' }, targets), h('td', { class: 'top' }, h('div', { class: 'row' }, opts)), h('td', { class: 'top' }, expect));
  });
  const simsPanel = panel('Security simulations (optional)',
    h('p', { class: 'dim', style: { marginTop: 0 } }, 'Safe by design and off unless ticked. They only talk to public test services, your own DNS domain, or hosts you type in. Everything uploaded is invented.'),
    h('div', { class: 'scroll' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Simulation'), h('th', null, 'Targets'), h('th', null, 'Options'), h('th', null, 'Expected verdict'))),
      h('tbody', null, simRows))));

  const start = h('button', { class: 'btn primary', type: 'button', disabled: S.live.running, onclick: async () => {
    const camp = draftCampaign();
    try {
      try {
        await api('POST', '/api/runs', camp);
      } catch (e) {
        // A port scan needs a yes for this run, every run.
        if (e.status !== 428 || !e.data || e.data.confirm !== 'portscan') throw e;
        if (!confirm('This campaign includes a port scan.\n\nIt will open TCP connections to: ' + e.data.targets + '.\n\nOnly scan hosts you are authorised to test. Run it now?')) return;
        await api('POST', '/api/runs?confirm_portscan=1', camp);
      }
      location.hash = '#/live';
    } catch (e) { oops(e); }
  } }, icon('play'), 'Start campaign');

  const actions = h('div', { class: 'row' }, start,
    h('button', { class: 'btn', type: 'button', onclick: async () => {
      try { download('campaign.yaml', await api('POST', '/api/campaign/yaml', draftCampaign()), 'application/yaml'); } catch (e) { oops(e); }
    } }, icon('download'), 'Download YAML'),
    h('button', { class: 'btn', type: 'button', onclick: async () => {
      const text = await pickFile('.yaml,.yml');
      if (!text) return;
      try { draft = await api('POST', '/api/campaign/parse', text); saveDraft(); render(); toast('Campaign loaded'); } catch (e) { oops(e); }
    } }, icon('upload'), 'Load YAML'),
    S.live.running ? h('span', { class: 'dim' }, 'A campaign is running; see the Live tab.') : null);

  return [settings, cats, simsPanel, actions];
}

// ---------- live view ----------

const liveEl = {};
const PREVIEW_IDLE = 'Live thumbnails of the browser tabs appear here in Preview, Crawl and Stream modes. Hit mode has no page to show.';
// One thumbnail per browser tab, laid out as a grid when there are several.
function showFrame(tab, b64) {
  const box = liveEl.frames;
  while (box.childElementCount <= tab) box.append(h('img', { alt: 'Live view of browser tab ' + (box.childElementCount + 1), hidden: true }));
  const img = box.children[tab];
  img.src = 'data:image/jpeg;base64,' + b64;
  img.hidden = false;
  box.dataset.n = box.querySelectorAll('img:not([hidden])').length;
  box.hidden = false;
  liveEl.previewText.hidden = true;
}
function clearFrames() {
  liveEl.frames.replaceChildren();
  liveEl.frames.hidden = true;
  liveEl.previewText.hidden = false;
}
function buildLive() {
  liveEl.title = h('h2', null, 'No campaign running');
  liveEl.meta = h('div', { class: 'dim' });
  liveEl.count = h('strong', { class: 'n' }, '0 / 0');
  liveEl.fill = h('i');
  liveEl.progress = h('div', { class: 'progress', role: 'progressbar', 'aria-valuemin': 0 }, liveEl.fill);
  liveEl.tiles = h('div');
  liveEl.cats = h('tbody');
  liveEl.log = h('div', { class: 'log', tabIndex: 0, role: 'log', 'aria-label': 'Event log' });
  liveEl.cursor = h('span', { class: 'cursor' });
  liveEl.prompt = h('div', { class: 'log-prompt', 'aria-hidden': 'true' }, 'root@stg:~# ', liveEl.cursor); // Retro only
  liveEl.log.append(liveEl.prompt);
  liveEl.frames = h('div', { class: 'frames', hidden: true });
  liveEl.previewText = h('span', null, PREVIEW_IDLE);
  liveEl.preview = h('div', { class: 'preview' }, liveEl.frames, liveEl.previewText);
  liveEl.previewUrl = h('div', { class: 'dim preview-url' }, '\u00A0');
  liveEl.report = h('a', { class: 'btn primary', hidden: true }, icon('report'), 'View report');
  liveEl.stop = h('button', { class: 'btn danger', type: 'button', hidden: true, onclick: stopRun }, icon('stop'), 'Stop');
  liveEl.root = [
    panel('Live run', h('div', { class: 'stack' },
      h('div', { class: 'row spread' }, h('div', null, liveEl.title, liveEl.meta), h('div', { class: 'row' }, liveEl.report, liveEl.stop)),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, liveEl.progress), liveEl.count))),
    liveEl.tiles,
    h('div', { class: 'grid-live' },
      panel('Tally by category', legend(), h('div', { class: 'scroll' }, h('table', null,
        h('thead', null, h('tr', null, h('th', null, 'Category'), h('th', null, 'Progress and split'), h('th', { class: 'n' }, 'Sites'),
          VERDICTS.map((v) => h('th', { class: 'n' }, VMETA[v].label)), h('th', null, 'Expected'))),
        liveEl.cats))),
      panel('Preview', liveEl.preview, liveEl.previewUrl)),
    panel('Event log', liveEl.log),
  ];
}

const clock = (t) => new Date(t).toLocaleTimeString([], { hour12: false });

// One log row. The same markup is a timeline entry in Clean and a terminal
// line in Retro; only the CSS differs.
function logLine(r) {
  const how = r.verdict === 'failed' ? r.fail_reason : (r.block_method || '');
  const chips = [];
  const chip = (text, cls) => { if (text) chips.push(h('span', { class: 'chip' + (cls ? ' ' + cls : '') }, text)); };
  chip(how + (r.probed ? ' (probe)' : ''));
  chip(r.status ? 'HTTP ' + r.status : '');
  const ms = fmtMs(r.timing && r.timing.total_ms);
  chip(ms === '-' ? '' : ms);
  chip(r.vendor_category);
  chip(r.detail);
  if (r.has_sent) chips.push(h('span', { class: 'chip' }, h('button', { class: 'linkbtn', type: 'button', onclick: () => viewSent(r) }, 'view upload')));
  chip(r.proceeded ? 'proceeded' : '');
  chip(r.pass === false ? 'expected ' + r.expected : '', 'alert');
  return h('div', { class: 'ev v-' + r.verdict + (r.parent_id ? ' hop' : '') },
    h('span', { class: 'ev-time' }, clock(r.time)),
    h('span', { class: 'ev-dot', 'aria-hidden': 'true' }),
    h('span', { class: 'ev-badge' }, badge(r.verdict)),
    h('span', { class: 'ev-main' },
      h('span', { class: 'ev-url', title: (r.parent_id ? 'Link followed from the page above: ' : '') + r.url }, r.url),
      chips.length ? h('span', { class: 'ev-meta' }, chips) : null));
}

// Each site is a group in the log: the page that was asked for, then the
// links a crawl followed from it. With several tabs the hops arrive mixed
// in with other sites, so they are slotted in under their own site.
const logGroups = new Map(); // result id -> its group element
function appendLog(lines) {
  const c = liveEl.log;
  const stick = c.scrollHeight - c.scrollTop - c.clientHeight < 60;
  for (const l of lines) c.insertBefore(l, liveEl.prompt);
  while (c.childElementCount > 400) {
    const old = c.firstElementChild;
    for (const id of old.ids || []) logGroups.delete(id);
    old.remove();
  }
  if (stick) c.scrollTop = c.scrollHeight;
}
function clearLog() {
  for (const el of [...liveEl.log.children]) if (el !== liveEl.prompt) el.remove();
  logGroups.clear();
}
function logResult(r) {
  const line = logLine(r);
  const group = r.parent_id ? logGroups.get(r.parent_id) : null;
  if (group) {
    const c = liveEl.log;
    const stick = c.scrollHeight - c.scrollTop - c.clientHeight < 60;
    group.append(line);
    group.classList.add('has-hops');
    group.ids.push(r.id);
    logGroups.set(r.id, group);
    if (stick) c.scrollTop = c.scrollHeight;
    return;
  }
  const g = h('div', { class: 'ev-group' }, line);
  g.ids = [r.id];
  logGroups.set(r.id, g);
  appendLog([g]);
}
function logText(msg) {
  appendLog([h('div', { class: 'ev sys' }, h('span', { class: 'ev-time' }, clock(Date.now())),
    h('span', { class: 'ev-dot', 'aria-hidden': 'true' }), h('span', { class: 'ev-main' }, msg))]);
}

// ---------- SASE tunnel shield ----------

function tunnelLabel(state, pop) {
  if (!state) return '';
  return 'Tunnel ' + state + (state === 'up' && pop ? ' (' + pop + ')' : '');
}
function showTunnel(t) {
  S.tunnel = t;
  const b = document.getElementById('shield');
  b.hidden = !t || !t.state;
  if (b.hidden) return;
  b.className = 'shield ' + t.state;
  document.getElementById('shield-text').textContent =
    t.state === 'up' ? 'SASE up' + (t.pop ? ' \u00B7 ' + t.pop : '') : t.state === 'down' ? 'SASE down' : 'SASE unknown';
  b.title = [
    t.state === 'up' ? 'Traffic is going through the SASE tunnel.' : t.state === 'down' ? 'Traffic is NOT going through the SASE tunnel.' : 'Could not check the SASE tunnel' + (t.error ? ': ' + t.error : '.'),
    t.ip ? 'Egress IP ' + t.ip + (t.isp ? ' (' + t.isp + ')' : '') : '',
    'Checked ' + clock(t.checked) + '. Click to check again.',
  ].filter(Boolean).join('\n');
}
document.getElementById('shield').addEventListener('click', async (e) => {
  const b = e.currentTarget;
  b.classList.add('busy');
  try { showTunnel(await api('POST', '/api/tunnel/check')); } catch (err) { oops(err); }
  b.classList.remove('busy');
});

function renderLiveCats() {
  const L = S.live;
  const total = { allowed: 0, blocked: 0, warned: 0, failed: 0 };
  liveEl.cats.replaceChildren(...(L.cats || []).map((c) => {
    for (const v of VERDICTS) total[v] += c[v];
    return h('tr', null,
      h('td', null, c.name), h('td', null, tallyBar(c, S.live.lap > 1 ? 0 : c.count - c.done)), h('td', { class: 'n' }, c.done + ' / ' + c.count),
      VERDICTS.map((v) => h('td', { class: 'n' }, c[v])),
      h('td', null, c.expect ? badge(c.expect) : h('span', { class: 'dim' }, '-')));
  }));
  if (!(L.cats || []).length) liveEl.cats.append(h('tr', null, h('td', { colSpan: 8, class: 'empty' }, 'Nothing yet. Start a campaign from the Campaign tab.')));
  liveEl.tiles.replaceChildren(tiles(total));
}

function renderLiveHead() {
  const L = S.live;
  const run = L.run;
  liveEl.title.textContent = run ? run.name : 'No campaign running';
  liveEl.meta.textContent = run
    ? 'Run #' + run.id + ' \u00B7 ' + (L.running ? 'running' : run.status) + (run.tunnel ? ' \u00B7 ' + tunnelLabel(run.tunnel, run.tunnel_pop).toLowerCase() : '') + ' \u00B7 egress IP ' + (run.egress_ip || 'unknown') + (run.note ? ' \u00B7 ' + run.note : '')
    : (L.running ? 'Starting\u2026' : '');
  const pass = L.lap ? 'Pass ' + L.lap + ' \u00B7 ' : '';
  liveEl.count.textContent = pass + L.done + ' / ' + L.total;
  liveEl.fill.style.width = (L.total ? (100 * L.done) / L.total : 0) + '%';
  liveEl.progress.setAttribute('aria-valuemax', L.total);
  liveEl.progress.setAttribute('aria-valuenow', L.done);
  liveEl.stop.hidden = !L.running;
  liveEl.report.hidden = L.running || !run;
  if (run) liveEl.report.href = '#/report/' + run.id;
  liveEl.cursor.hidden = false;

  const st = document.getElementById('status');
  st.textContent = L.running ? 'Running ' + pass.toLowerCase() + L.done + ' / ' + L.total : 'Idle';
  st.className = 'status' + (L.running ? ' running' : '');
  document.getElementById('stop').hidden = !L.running;
}

function stopRun() { api('POST', '/api/stop').then(() => logText('Stop requested.')).catch(oops); }
document.getElementById('stop').addEventListener('click', stopRun);

function connectEvents() {
  const es = new EventSource('/api/events');
  const on = (name, fn) => es.addEventListener(name, (e) => fn(JSON.parse(e.data)));
  on('hello', (snap) => {
    S.live = { ...snap, cats: snap.cats || [], log: snap.log || [] };
    clearLog();
    S.live.log.forEach(logResult);
    liveEl.log.scrollTop = liveEl.log.scrollHeight;
    clearFrames();
    (snap.frames || []).forEach((f, i) => { if (f) showFrame(i, f); });
    renderLiveHead(); renderLiveCats();
    if (route().name === 'campaign') render();
  });
  on('frame', (e) => showFrame(e.tab || 0, e.frame));
  on('lap', (e) => {
    Object.assign(S.live, { lap: e.lap, done: 0, total: e.total });
    for (const c of S.live.cats) c.done = 0;
    logText('Pass ' + e.lap + ' started.');
    renderLiveHead(); renderLiveCats();
  });
  on('tunnel', showTunnel);
  on('run_start', (e) => {
    S.live = { running: true, run: e.run, done: 0, total: e.total, lap: e.lap || 0, log: [], cats: e.plan.map((p) => ({ ...p, done: 0, allowed: 0, blocked: 0, warned: 0, failed: 0 })) };
    clearLog();
    clearFrames(); liveEl.previewUrl.textContent = '\u00A0';
    logText('Run #' + e.run.id + ' started: ' + e.run.name + ' (' + e.total + ' requests, egress IP ' + (e.run.egress_ip || 'unknown') + ')');
    renderLiveHead(); renderLiveCats();
  });
  let pending = false;
  on('result', (e) => {
    const r = e.result;
    S.live.done = e.done;
    const c = S.live.cats.find((x) => x.id === r.category);
    if (c) { if (!r.parent_id) c.done++; c[r.verdict] = (c[r.verdict] || 0) + 1; }
    if (r.mode !== 'hit' && r.mode !== 'sim') liveEl.previewUrl.textContent = r.final_url || r.url;
    logResult(r);
    if (!pending) { // coalesce table redraws to one per frame
      pending = true;
      requestAnimationFrame(() => { pending = false; renderLiveHead(); renderLiveCats(); });
    }
  });
  on('log', (e) => logText(e.message));
  on('run_end', (e) => {
    S.live.run = e.run;
    logText('Run #' + e.run.id + ' ' + e.run.status + ': ' + e.done + ' of ' + e.total + ' requests.');
  });
  on('idle', () => {
    S.live.running = false;
    clearFrames();
    renderLiveHead();
    if (['campaign', 'history'].includes(route().name)) render();
  });
}

// ---------- history ----------

let cmpSel = []; // run ids ticked for comparison

async function viewHistory() {
  const runs = await api('GET', '/api/runs');
  if (!runs.length) return [panel('History', h('div', { class: 'empty' }, 'No runs yet.'))];
  cmpSel = cmpSel.filter((id) => runs.some((r) => r.id === id));
  const boxes = new Map();
  const cmpBtn = h('button', { class: 'btn', type: 'button', onclick: () => {
    const [a, b] = [...cmpSel].sort((x, y) => x - y); // older run is the baseline
    location.hash = '#/compare/' + a + '/' + b;
  } }, icon('compare'), 'Compare selected');
  const cmpHint = h('span', { class: 'dim' });
  function syncCmp() {
    for (const [id, box] of boxes) box.checked = cmpSel.includes(id);
    cmpBtn.disabled = cmpSel.length !== 2;
    cmpHint.textContent = cmpSel.length === 2 ? 'Run #' + Math.min(...cmpSel) + ' is the baseline.' : 'Tick two runs to see what changed between them, e.g. tunnel off and tunnel on.';
  }
  const rows = runs.map((r) => {
    const total = VERDICTS.reduce((a, v) => a + (r.tally[v] || 0), 0);
    const box = h('input', { type: 'checkbox', 'aria-label': 'Select run #' + r.id + ' to compare', onchange: (e) => {
      cmpSel = cmpSel.filter((id) => id !== r.id);
      if (e.target.checked) cmpSel.push(r.id);
      if (cmpSel.length > 2) cmpSel.shift(); // a third tick replaces the oldest tick
      syncCmp();
    } });
    boxes.set(r.id, box);
    return h('tr', null,
      h('td', null, box),
      h('td', { class: 'n' }, '#' + r.id),
      h('td', null, h('a', { href: '#/report/' + r.id }, r.name)),
      h('td', { class: 'nowrap' }, new Date(r.started).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }), h('div', { class: 'dim' }, 'took ' + fmtDuration(r.started, r.ended))),
      h('td', null, r.status), h('td', { class: 'nowrap' }, r.tunnel ? r.tunnel + (r.tunnel_pop ? ' (' + r.tunnel_pop + ')' : '') : '-', h('div', { class: 'dim' }, r.egress_ip || '')),
      h('td', { class: 'n' }, total), h('td', null, tallyBar(r.tally)),
      VERDICTS.map((v) => h('td', { class: 'n' }, r.tally[v] || 0)),
      h('td', null, h('div', { class: 'row nowrap' },
        h('button', { class: 'btn small icon-only', type: 'button', title: 'Run again: load this campaign into the builder', 'aria-label': 'Run again', onclick: async () => {
          try { draft = await api('GET', '/api/runs/' + r.id + '/campaign'); saveDraft(); location.hash = '#/campaign'; } catch (e) { oops(e); }
        } }, icon('again')),
        h('button', { class: 'btn small icon-only', type: 'button', title: 'Delete this run', 'aria-label': 'Delete run #' + r.id, onclick: async () => {
          if (!confirm('Delete run #' + r.id + ' and its results?')) return;
          try { await api('DELETE', '/api/runs/' + r.id); render(); } catch (e) { oops(e); }
        } }, icon('trash')))));
  });
  syncCmp();
  return [panel('History', h('div', { class: 'row', style: { marginBottom: '10px' } }, cmpBtn, cmpHint), legend(), h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, h('th', null, h('span', { class: 'sr' }, 'Compare')), h('th', { class: 'n' }, 'Run'), h('th', null, 'Campaign'), h('th', null, 'Started'),
      h('th', null, 'Status'), h('th', null, 'Tunnel and egress IP'), h('th', { class: 'n' }, 'Requests'), h('th', null, 'Split'),
      VERDICTS.map((v) => h('th', { class: 'n' }, VMETA[v].label)), h('th', null, ''))),
    h('tbody', null, rows))))];
}

// ---------- report ----------

async function viewReport(id) {
  const rep = await api('GET', '/api/runs/' + id);
  const run = rep.run;
  const T = rep.totals;
  const exp = (fmt, theme, label) => h('a', { class: 'btn small', href: '/api/runs/' + id + '/export?format=' + fmt + (theme ? '&theme=' + theme : ''), download: '' }, icon('download'), label);
  const meta = (k, v) => h('div', null, h('div', { class: 'dim' }, k), h('strong', null, v));

  const head = panel('Report: run #' + run.id, h('div', { class: 'stack' },
    h('div', { class: 'row spread' }, h('h2', null, run.name),
      h('div', { class: 'row' }, h('span', { class: 'dim' }, 'Export'), exp('html', 'clean', 'HTML'), exp('html', 'retro', 'HTML (Retro)'), exp('csv', '', 'CSV'), exp('json', '', 'JSON'))),
    h('div', { class: 'row', style: { gap: '10px 32px' } },
      meta('Started', fmtTime(run.started)), meta('Duration', fmtDuration(run.started, run.ended)),
      meta('Status', run.status + (run.note ? ' (' + run.note + ')' : '')), run.tunnel ? meta('SASE tunnel', run.tunnel + (run.tunnel_pop ? ' (' + run.tunnel_pop + ')' : '')) : null, meta('Egress IP', run.egress_ip || 'unknown'), meta('Requests', T.total))));

  const asserted = rep.pass + rep.fail > 0;
  const tileRow = tiles(T, h('div', { class: 'tile' },
    h('div', { class: 'tile-label' }, 'Expected verdicts'),
    h('div', { class: 'tile-num' }, asserted ? rep.pass + ' / ' + rep.fail : '-'),
    h('div', { class: 'tile-sub' }, asserted ? 'passed / failed' : 'none set')));

  const cell = (t, v) => h('td', { class: 'n' }, t[v], ' ', h('span', { class: 'dim' }, pct(t[v], t.total)));
  const cats = panel('Results by category', legend(), h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Category'), h('th', null, 'Split'), h('th', { class: 'n' }, 'Total'),
      VERDICTS.map((v) => h('th', { class: 'n' }, VMETA[v].label)),
      h('th', { class: 'n', title: 'Blocks and warnings by enforcement point' }, 'Web / DNS / other'), h('th', null, 'Inspected'), h('th', null, 'Expected'), h('th', null, 'Result'))),
    h('tbody', null, rep.categories.map((c) => h('tr', null,
      h('td', { class: 'top' }, h('strong', null, c.name),
        c.fortiguard && c.fortiguard.length ? h('div', { class: 'dim' }, 'FortiGuard: ' + c.fortiguard.join(', ')) : null,
        c.vendor_categories && c.vendor_categories.length ? h('div', { class: 'dim' }, 'Reported by service: ' + c.vendor_categories.join(', ')) : null),
      h('td', null, tallyBar(c.tally)), h('td', { class: 'n' }, c.tally.total),
      VERDICTS.map((v) => cell(c.tally, v)),
      h('td', { class: 'n' }, c.tally.webfilter + ' / ' + c.tally.dnsfilter + ' / ' + c.tally.other_block),
      h('td', null, c.inspected + ' yes, ' + c.not_inspected + ' no'),
      h('td', null, c.expected ? badge(c.expected) : h('span', { class: 'dim' }, '-')),
      h('td', null, !c.expected ? h('span', { class: 'dim' }, '-')
        : c.fail ? h('span', { class: 'res fail' }, '\u2715 ' + c.fail + ' of ' + c.tally.total + ' failed') : h('span', { class: 'res pass' }, '\u2713 Pass'))))),
    h('tfoot', null, h('tr', null, h('td', null, 'All categories'), h('td'), h('td', { class: 'n' }, T.total),
      VERDICTS.map((v) => cell(T, v)), h('td', { class: 'n' }, T.webfilter + ' / ' + T.dnsfilter + ' / ' + T.other_block),
      h('td'), h('td'), h('td', null, asserted ? rep.pass + ' passed, ' + rep.fail + ' failed' : ''))))));

  const latRow = (name, l) => h('tr', null, h('td', null, name), h('td', { class: 'n' }, l.count),
    ['min_ms', 'median_ms', 'p95_ms', 'avg_ms', 'max_ms', 'median_ttfb_ms'].map((k) => h('td', { class: 'n' }, fmtMs(l[k]))));
  const latency = panel('Latency by category',
    h('p', { class: 'dim', style: { marginTop: 0 } }, 'Total request time for requests that received a response (including block pages).'),
    h('div', { class: 'scroll' }, h('table', null,
      h('thead', null, h('tr', null, h('th', null, 'Category'), ['Responses', 'Min', 'Median', '95th pct', 'Average', 'Max', 'Median first byte'].map((x) => h('th', { class: 'n' }, x)))),
      h('tbody', null, rep.categories.map((c) => latRow(c.name, c.latency))),
      h('tfoot', null, latRow('All categories', rep.latency)))));

  // Sites, with filters.
  const body = h('tbody');
  const shown = h('span', { class: 'dim' });
  const filt = { verdict: '', text: '' };
  function fill() {
    const q = filt.text.toLowerCase();
    const list = rep.results.filter((r) => (!filt.verdict || r.verdict === filt.verdict) &&
      (!q || (r.url + ' ' + r.category_name + ' ' + (r.vendor_category || '') + ' ' + (r.rule || '')).toLowerCase().includes(q)));
    shown.textContent = list.length + ' of ' + rep.results.length + ' shown';
    body.replaceChildren(...list.map((r) => h('tr', null,
      h('td', { class: 'top' }, r.category_name, h('div', { class: 'dim' }, r.mode)),
      h('td', { class: 'url top' }, r.parent_id ? h('span', { class: 'dim' }, '\u21B3 ') : null, r.url,
        r.final_url && r.final_url !== r.url ? h('div', { class: 'dim' }, '\u2192 ' + r.final_url) : null,
        r.detail ? h('div', { class: 'dim' }, r.detail) : null,
        r.has_sent ? h('div', null, h('button', { class: 'linkbtn', type: 'button', onclick: () => viewSent(r) }, 'View what was uploaded')) : null),
      h('td', { class: 'top' }, badge(r.verdict), r.proceeded ? h('span', { class: 'dim' }, ' proceeded') : null,
        r.screenshot ? h('div', null, h('a', { href: '/api/screenshots/' + encodeURIComponent(r.screenshot), target: '_blank', rel: 'noopener' }, 'screenshot')) : null),
      h('td', { class: 'top' }, r.verdict === 'failed' ? r.fail_reason : (r.block_method || ''),
        r.probed ? h('span', { class: 'dim', title: 'Classified by the TLS probe after a certificate error' }, ' (probe)') : null),
      h('td', { class: 'top' }, r.vendor_category || ''),
      h('td', { class: 'n top' }, r.status || '-'),
      h('td', { class: 'top', title: r.tls_issuer || '' }, r.inspected || '-'),
      h('td', { class: 'n top' }, fmtMs(r.timing.total_ms)), h('td', { class: 'n top' }, fmtBytes(r.bytes)),
      h('td', { class: 'top' }, r.rule ? [r.rule, ' ', h('span', { class: 'dim' }, r.confidence)] : ''),
      h('td', { class: 'top' }, !r.expected ? '' : r.pass ? h('span', { class: 'res pass' }, '\u2713 Pass') : h('span', { class: 'res fail' }, '\u2715 Expected ' + r.expected)))));
    if (!list.length) body.append(h('tr', null, h('td', { colSpan: 11, class: 'empty' }, 'No sites match.')));
  }
  fill();
  const sites = panel('Sites',
    h('div', { class: 'row', style: { marginBottom: '10px' } },
      h('div', { style: { width: '170px' } }, h('select', { 'aria-label': 'Filter by verdict', onchange: (e) => { filt.verdict = e.target.value; fill(); } },
        h('option', { value: '' }, 'All verdicts'), VERDICTS.map((v) => h('option', { value: v }, VMETA[v].label + ' (' + T[v] + ')')))),
      h('div', { style: { width: '280px' } }, h('input', { type: 'search', placeholder: 'Filter by URL, category or rule', 'aria-label': 'Filter sites', oninput: (e) => { filt.text = e.target.value; fill(); } })),
      shown),
    h('div', { class: 'scroll' }, h('table', null,
      h('thead', null, h('tr', null, ['Category', 'URL', 'Verdict', 'How', 'Service category'].map((x) => h('th', null, x)), h('th', { class: 'n' }, 'Status'),
        h('th', null, 'Inspected'), h('th', { class: 'n' }, 'Time'), h('th', { class: 'n' }, 'Bytes'), h('th', null, 'Rule'), h('th', null, 'Expected'))),
      body)));

  const withShots = rep.results.filter((r) => r.screenshot);
  const shots = withShots.length ? panel('Block and warning pages', h('div', { class: 'shots' }, withShots.map((r) => {
    const src = '/api/screenshots/' + encodeURIComponent(r.screenshot);
    return h('figure', null,
      h('a', { href: src, target: '_blank', rel: 'noopener' }, h('img', { src, loading: 'lazy', alt: 'Screenshot of the ' + r.verdict + ' page for ' + r.url })),
      h('figcaption', null, badge(r.verdict), ' ', r.url));
  }))) : null;

  return [head, tileRow, cats, latency, sites, shots].filter(Boolean);
}

// ---------- compare ----------

async function viewCompare(a, b) {
  const c = await api('GET', '/api/compare?a=' + encodeURIComponent(a) + '&b=' + encodeURIComponent(b));
  const A = c.a, B = c.b;
  const exp = (fmt, label) => h('a', { class: 'btn small', href: '/api/compare?a=' + A.id + '&b=' + B.id + '&format=' + fmt, download: '' }, icon('download'), label);
  const delta = (x, y) => {
    const d = y - x;
    return h('span', { class: 'delta' + (d ? ' moved' : '') }, d > 0 ? '+' + d : d < 0 ? '\u2212' + (-d) : '\u00B10');
  };
  const runCard = (tag, r, t, pass, fail) => h('div', { class: 'cmp-run' },
    h('div', { class: 'dim' }, tag),
    h('h2', null, h('a', { href: '#/report/' + r.id }, '#' + r.id + ' ' + r.name)),
    h('div', { class: 'dim' }, fmtTime(r.started) + ' \u00B7 ' + r.status),
    h('div', null, 'SASE tunnel: ', h('strong', null, r.tunnel ? r.tunnel + (r.tunnel_pop ? ' (' + r.tunnel_pop + ')' : '') : 'not checked'),
      ' \u00B7 egress IP ', h('strong', null, r.egress_ip || 'unknown')),
    h('div', null, t.total + ' requests' + (pass + fail ? ' \u00B7 expected verdicts: ' + pass + ' passed, ' + fail + ' failed' : '')),
    tallyBar(t));

  const head = panel('Compare runs', h('div', { class: 'stack' },
    h('div', { class: 'row spread' },
      h('div', { class: 'dim' }, 'Sites are matched by category and URL. Pages a crawl happened to follow are left out.'),
      h('div', { class: 'row' },
        h('a', { class: 'btn small', href: '#/compare/' + B.id + '/' + A.id }, icon('compare'), 'Swap'),
        h('span', { class: 'dim' }, 'Export'), exp('csv', 'CSV'), exp('json', 'JSON'))),
    h('div', { class: 'grid2' }, runCard('Baseline', A, c.totals_a, c.pass_a, c.fail_a), runCard('Compared with', B, c.totals_b, c.pass_b, c.fail_b)),
    legend()));

  const tileRow = h('div', { class: 'tiles' },
    VERDICTS.map((v) => h('div', { class: 'tile v-' + v },
      h('div', { class: 'tile-label' }, h('span', { class: 'ico', 'aria-hidden': 'true' }, VMETA[v].icon), VMETA[v].label),
      h('div', { class: 'tile-num' }, c.totals_a[v] + ' \u2192 ' + c.totals_b[v]),
      h('div', { class: 'tile-sub' }, delta(c.totals_a[v], c.totals_b[v]), ' requests'))),
    h('div', { class: 'tile' },
      h('div', { class: 'tile-label' }, 'Sites in both runs'),
      h('div', { class: 'tile-num' }, c.changes.length + ' / ' + c.both),
      h('div', { class: 'tile-sub' }, 'changed verdict')));

  const pair = (x, y) => h('td', { class: 'n' }, x + ' \u2192 ' + y, ' ', delta(x, y));
  const cats = panel('By category', h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Category'), h('th', null, 'Run #' + A.id), h('th', null, 'Run #' + B.id),
      VERDICTS.map((v) => h('th', { class: 'n' }, VMETA[v].label)), h('th', { class: 'n' }, 'Median time'), h('th', { class: 'n' }, 'Sites changed'))),
    h('tbody', null, c.categories.map((k) => h('tr', null,
      h('td', null, h('strong', null, k.name)),
      h('td', null, k.a.total ? tallyBar(k.a) : h('span', { class: 'dim' }, 'not run')),
      h('td', null, k.b.total ? tallyBar(k.b) : h('span', { class: 'dim' }, 'not run')),
      VERDICTS.map((v) => pair(k.a[v], k.b[v])),
      h('td', { class: 'n' }, fmtMs(k.median_ms_a) + ' \u2192 ' + fmtMs(k.median_ms_b)),
      h('td', { class: 'n' }, k.changed || h('span', { class: 'dim' }, '0'))))),
    h('tfoot', null, h('tr', null, h('td', null, 'All categories'), h('td'), h('td'),
      VERDICTS.map((v) => pair(c.totals_a[v], c.totals_b[v])),
      h('td', { class: 'n' }, fmtMs(c.median_ms_a) + ' \u2192 ' + fmtMs(c.median_ms_b)), h('td', { class: 'n' }, c.changes.length))))));

  const cellV = (v, how) => v ? h('td', { class: 'top' }, badge(v), how ? h('span', { class: 'dim' }, ' ' + how) : null) : h('td', { class: 'top dim' }, 'not tested');
  const siteTable = (list) => h('div', { class: 'scroll' }, h('table', null,
    h('thead', null, h('tr', null, h('th', null, 'Category'), h('th', null, 'URL'), h('th', null, 'Run #' + A.id), h('th', null, 'Run #' + B.id))),
    h('tbody', null, list.map((x) => h('tr', null, h('td', { class: 'top' }, x.category_name), h('td', { class: 'url top' }, x.url),
      cellV(x.before, x.before_how), cellV(x.after, x.after_how))))));
  const changes = panel('Sites whose verdict changed (' + c.changes.length + ')',
    c.changes.length ? siteTable(c.changes)
      : h('div', { class: 'empty' }, c.both ? (c.both === 1 ? 'The one site tested in both runs got the same verdict.' : 'All ' + c.both + ' sites tested in both runs got the same verdict.') : 'These runs have no sites in common.'));
  const only = (list, id) => list.length ? h('details', null, h('summary', null, list.length + ' sites tested only in run #' + id), siteTable(list)) : null;
  const extras = c.only_a.length || c.only_b.length ? panel('Not in both runs', h('div', { class: 'stack' }, only(c.only_a, A.id), only(c.only_b, B.id))) : null;

  return [head, tileRow, cats, changes, extras].filter(Boolean);
}

// ---------- settings ----------

async function viewSettings() {
  const cfg = await api('GET', '/api/config');
  const field = (label, input, hint) => h('div', { class: 'field' }, h('label', null, label), input, hint ? h('div', { class: 'dim' }, hint) : null);
  const text = (obj, key, attrs) => h('input', { type: 'text', ...attrs, value: obj[key] ?? '', oninput: (e) => { obj[key] = e.target.value; } });
  const num = (obj, key, attrs) => h('input', { type: 'number', ...attrs, value: obj[key] ?? 0, oninput: (e) => { obj[key] = Number(e.target.value) || 0; } });
  const lines = (obj, key, attrs) => h('textarea', { ...attrs, style: { minHeight: '70px' }, value: (obj[key] || []).join('\n'),
    oninput: (e) => { obj[key] = e.target.value.split('\n').map((s) => s.trim()).filter(Boolean); } });

  const general = panel('Settings', h('div', { class: 'stack' },
    h('div', { class: 'fields' },
      field('Custom token', text(cfg.verdict, 'custom_token', { placeholder: 'e.g. STG-7f3a9c' }), 'A unique string you place in your block and warning replacement messages. Highest-confidence match.'),
      field('Block portal IPs (one per line)', lines(cfg.verdict, 'block_portal_ips', { placeholder: '208.91.112.55' }), 'Added to the vendor defaults. Supporting evidence for DNS filter blocks.'),
      field('Extra signature files (one path per line)', lines(cfg.verdict, 'signature_files'), 'YAML rule files for other vendors.')),
    h('div', { class: 'fields' },
      field('Max hit-mode requests at once', num(cfg.limits, 'max_concurrency', { min: 1, max: 64 })),
      field('Max browser tabs at once', num(cfg.limits, 'max_browser_tabs', { min: 1, max: 8 }), 'Each tab uses memory; 4 is a sensible ceiling.'),
      field('Max requests per minute', num(cfg.limits, 'max_requests_per_minute', { min: 0 }), '0 = no cap'),
      field('Max total bandwidth', text(cfg.limits, 'max_total_bytes', { placeholder: '2GB' }), 'A campaign stops when it reaches this, continuous ones too. 0 = no cap.'),
      field('Egress IP lookup URL', text(cfg, 'egress_ip_url'), 'Empty = do not look up.')),
    h('div', { class: 'fields' },
      field('Hit mode User-Agent', text(cfg.hit, 'user_agent', { placeholder: 'Built-in Chrome User-Agent' })),
      field('Browser path', text(cfg.browser, 'path', { placeholder: 'Auto-detect Chrome, Chromium or Edge' }),
        S.state.browser.path ? 'Using ' + S.state.browser.path : (S.state.browser.error || 'No browser found; only hit mode is available.')),
      field('Visible browser window size', text(cfg.browser, 'window_size', { placeholder: '1100,800' }), 'width,height'),
      field('Visible browser window position', text(cfg.browser, 'window_position', { placeholder: '860,40' }), 'x,y from the top left, to sit beside this UI'),
      field('UI port', num(cfg.ui, 'port', { min: 0, max: 65535 }), 'Default 7840; 0 = random. Applies at next start.'),
      field('At start', h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: cfg.ui.open_browser, onchange: (e) => { cfg.ui.open_browser = e.target.checked; } }), 'Open the UI in the browser'))),
    h('div', { class: 'fields' },
      field('Your own upload URL (optional)', text(cfg.security, 'sink_url', { placeholder: 'Public test services' }), 'Send DLP uploads and beacons to a server of yours instead of dlptest.com and httpbin.org.'),
      field('DNS test domain', text(cfg.security, 'dns_domain', { placeholder: 'dnstest.example.com' }), 'A domain you control, for the DNS lookup simulation.'),
      field('Port scan: connections per second', num(cfg.security.portscan, 'rate_per_sec', { min: 1, max: 100 })),
      field('Port scan: most ports per target', num(cfg.security.portscan, 'max_ports', { min: 1, max: 1024 }))),
    h('div', { class: 'fields' },
      field('SASE tunnel check URL', text(cfg.tunnel_check, 'url', { placeholder: 'https://speed.fortisase.com/ip_info' }), 'Returns JSON saying whether you are behind the tunnel. Empty = no check.'),
      field('Tunnel field', text(cfg.tunnel_check, 'pop_field', { placeholder: 'sase_pop' }), 'JSON field that is set only when the tunnel is up.'),
      field('Re-check every (seconds)', num(cfg.tunnel_check, 'interval_seconds', { min: 0 }), '0 = only at campaign start and on click.')),
    h('div', { class: 'row' },
      h('button', { class: 'btn primary', type: 'button', onclick: async () => {
        try { cfg.ui.theme = document.documentElement.dataset.theme; await api('PUT', '/api/config', cfg); S.state = await api('GET', '/api/state'); toast('Settings saved'); render(); } catch (e) { oops(e); }
      } }, icon('check'), 'Save settings'),
      h('span', { class: 'dim' }, 'Stored in ' + S.state.paths.config))));

  // Category editor.
  let cat = structuredClone(S.catalog);
  let cur = 0;
  const editor = h('div');
  const list = h('select', { size: 10, style: { height: '260px' }, 'aria-label': 'Categories', onchange: (e) => { cur = Number(e.target.value); drawEditor(); } });
  function drawList() {
    list.replaceChildren(...cat.categories.map((c, i) => h('option', { value: i, selected: i === cur }, c.name + ' (' + c.urls.length + ')')));
  }
  function drawEditor() {
    const c = cat.categories[cur];
    if (!c) { editor.replaceChildren(h('div', { class: 'empty' }, 'No category selected.')); return; }
    editor.replaceChildren(h('div', { class: 'stack' },
      h('div', { class: 'fields' },
        field('Name', h('input', { type: 'text', value: c.name, oninput: (e) => { c.name = e.target.value; drawList(); } })),
        field('ID', h('input', { type: 'text', value: c.id, oninput: (e) => { c.id = e.target.value.trim(); } }), 'Lowercase letters, digits, hyphens. Campaigns refer to this.'),
        field('FortiGuard categories (comma separated)', h('input', { type: 'text', value: (c.fortiguard || []).join(', '),
          oninput: (e) => { c.fortiguard = e.target.value.split(',').map((s) => s.trim()).filter(Boolean); } }))),
      field('URLs (one per line)', h('textarea', { value: c.urls.join('\n'), spellcheck: false,
        oninput: (e) => { c.urls = e.target.value.split('\n').map((s) => s.trim()).filter(Boolean); drawList(); } })),
      field('Stream mode URLs (optional, one per line)', h('textarea', { value: (c.stream_urls || []).join('\n'), spellcheck: false, style: { minHeight: '70px' },
        oninput: (e) => { c.stream_urls = e.target.value.split('\n').map((s) => s.trim()).filter(Boolean); } }),
        'Pages that start playing video or audio straight away. Stream mode uses these instead of the list above.')));
  }
  const saveCats = async (fn) => {
    try { S.catalog = await fn(); cat = structuredClone(S.catalog); cur = Math.min(cur, cat.categories.length - 1); drawList(); drawEditor(); toast('Categories saved'); } catch (e) { oops(e); }
  };
  drawList(); drawEditor();

  const cats = panel('URL categories', h('div', { class: 'stack' },
    h('div', { class: 'grid2', style: { gridTemplateColumns: 'minmax(220px,1fr) minmax(0,3fr)' } },
      h('div', { class: 'stack' }, list,
        h('div', { class: 'row' },
          h('button', { class: 'btn small', type: 'button', onclick: () => {
            let n = 1; while (cat.categories.some((c) => c.id === 'custom-' + n)) n++;
            cat.categories.push({ id: 'custom-' + n, name: 'Custom ' + n, fortiguard: [], urls: [] }); cur = cat.categories.length - 1; drawList(); drawEditor();
          } }, icon('plus'), 'Add'),
          h('button', { class: 'btn small', type: 'button', onclick: () => {
            if (!cat.categories[cur] || !confirm('Remove "' + cat.categories[cur].name + '"? This applies when you save.')) return;
            cat.categories.splice(cur, 1); cur = Math.max(0, cur - 1); drawList(); drawEditor();
          } }, icon('trash'), 'Remove'))),
      editor),
    h('div', { class: 'row' },
      h('button', { class: 'btn primary', type: 'button', onclick: () => saveCats(() => api('PUT', '/api/categories', cat)) }, icon('check'), 'Save categories'),
      h('a', { class: 'btn', href: '/api/categories/export', download: '' }, icon('download'), 'Export YAML'),
      h('button', { class: 'btn', type: 'button', onclick: async () => { const t = await pickFile('.yaml,.yml'); if (t) saveCats(() => api('POST', '/api/categories/import', t)); } }, icon('upload'), 'Import YAML'),
      h('button', { class: 'btn', type: 'button', onclick: () => { if (confirm('Replace all categories with the built-in defaults?')) saveCats(() => api('POST', '/api/categories/reset')); } }, icon('again'), 'Reset to defaults'),
      h('span', { class: 'dim' }, 'Stored in ' + S.state.paths.categories))));

  return [general, cats];
}

// ---------- router ----------

function route() {
  const parts = location.hash.replace(/^#\/?/, '').split('/');
  return { name: parts[0] || 'campaign', arg: parts[1], arg2: parts[2] };
}

let renderSeq = 0;
async function render() {
  const r = route();
  const seq = ++renderSeq;
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.getAttribute('href') === '#/' + (r.name === 'report' || r.name === 'compare' ? 'history' : r.name)) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  const view = document.getElementById('view');
  let nodes;
  try {
    if (r.name === 'live') nodes = liveEl.root;
    else if (r.name === 'history') nodes = await viewHistory();
    else if (r.name === 'report') nodes = await viewReport(r.arg);
    else if (r.name === 'compare') nodes = await viewCompare(r.arg, r.arg2);
    else if (r.name === 'settings') nodes = await viewSettings();
    else nodes = viewCampaign();
  } catch (e) {
    nodes = [panel('Error', h('div', { class: 'empty' }, e.message))];
  }
  if (seq !== renderSeq) return; // a newer navigation won
  view.replaceChildren(...nodes);
  if (r.name === 'live') liveEl.log.scrollTop = liveEl.log.scrollHeight;
}

(async function init() {
  applyTheme(document.documentElement.dataset.theme);
  buildLive();
  try {
    [S.state, S.catalog] = await Promise.all([api('GET', '/api/state'), api('GET', '/api/categories')]);
  } catch (e) {
    document.getElementById('view').replaceChildren(panel('Error', h('div', { class: 'empty' }, 'Cannot reach STG: ' + e.message)));
    return;
  }
  showTunnel(S.state.tunnel);
  S.live = { ...S.state.live, cats: S.state.live.cats || [], log: S.state.live.log || [] };
  renderLiveHead(); renderLiveCats();
  window.addEventListener('hashchange', render);
  connectEvents();
  render();
})();
