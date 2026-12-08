// Sheet portal: fast server on Cloudflare Workers + D1.
// Every tab, login and change is stored encrypted (AES-GCM, key in the DATA_KEY secret),
// on top of Cloudflare's own encryption at rest. People only ever receive their own tabs.
//
// Secrets / settings (Worker > Settings > Variables and Secrets):
//   DATA_KEY    base64 of 32 random bytes (encrypts everything stored)
//   IMPORT_KEY  long random string (only for the one-time copy from Google)
//   GAS_URL     the Google Apps Script web app URL (source for the copy, and backups)
//   ORIGINS     comma-separated sites allowed to call this API
// Binding: DB (D1 database)

const EXTRA_ROWS = 15, MIN_COLS = 8, SESSION_DAYS = 30, MAX_TRIES = 5, LOCK_MIN = 15, MIN_PW = 12;

/* ---------------- tiny helpers ---------------- */
const te = new TextEncoder(), td = new TextDecoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const b64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 32768) s += String.fromCharCode.apply(null, u8.subarray(i, i + 32768)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const sleep = ms => new Promise(r => setTimeout(r, ms));
function fail(msg) { const e = new Error(msg); e.user = true; throw e; }
function colName(c) { let s = ''; c++; while (c > 0) { const m = (c - 1) % 26; s = String.fromCharCode(65 + m) + s; c = Math.floor((c - 1) / 26); } return s; }
function colNum(s) { let n = 0; s = s.toUpperCase(); for (const ch of s) n = n * 26 + ch.charCodeAt(0) - 64; return n - 1; }
function parseA1(ref) { const m = /^\$?([A-Z]{1,3})\$?(\d{1,6})$/i.exec(String(ref)); return m ? { r: +m[2] - 1, c: colNum(m[1]) } : null; }
const a1 = (r, c) => colName(c) + (r + 1);
function nowStr() {
  return new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/London', day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false })
    .format(new Date()).replace(',', '');
}
function rid(n = 8) { return hex(crypto.getRandomValues(new Uint8Array(n))).slice(0, n); }

/* ---------------- encryption ---------------- */
let KEY = null;
async function key(env) {
  if (!KEY) KEY = await crypto.subtle.importKey('raw', unb64(env.DATA_KEY), 'AES-GCM', false, ['encrypt', 'decrypt']);
  return KEY;
}
async function seal(env, obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await key(env), te.encode(JSON.stringify(obj))));
  const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
  return b64(out);
}
async function open(env, s) {
  const u = unb64(s);
  return JSON.parse(td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12) }, await key(env), u.subarray(12))));
}
async function sha(s) { return hex(await crypto.subtle.digest('SHA-256', te.encode(s))); }

/* ---------------- storage ---------------- */
let READY = false;
async function ready(env) {
  if (READY) return;
  await env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL, ver INTEGER NOT NULL DEFAULT 0)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS changes (id TEXT PRIMARY KEY, seq INTEGER NOT NULL, status TEXT NOT NULL, v TEXT NOT NULL)'),
    env.DB.prepare('CREATE INDEX IF NOT EXISTS changes_status ON changes(status, seq)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS sessions (h TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS tries (h TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)')
  ]);
  READY = true;
}
async function getKV(env, k) {
  const row = await env.DB.prepare('SELECT v, ver FROM kv WHERE k = ?').bind(k).first();
  return row ? { val: await open(env, row.v), ver: row.ver } : null;
}
async function putKV(env, k, val, ver) {
  const v = await seal(env, val);
  if (ver === undefined) { await env.DB.prepare('INSERT INTO kv (k, v, ver) VALUES (?, ?, 1) ON CONFLICT(k) DO UPDATE SET v = excluded.v, ver = kv.ver + 1').bind(k, v).run(); return true; }
  const r = await env.DB.prepare('UPDATE kv SET v = ?, ver = ver + 1 WHERE k = ? AND ver = ?').bind(v, k, ver).run();
  return r.meta.changes === 1;
}
// read-change-write with retry if someone else saved the same thing at the same moment
async function mutate(env, k, fn) {
  for (let i = 0; i < 6; i++) {
    const cur = await getKV(env, k);
    if (!cur) fail('Not found.');
    const out = await fn(cur.val);
    if (await putKV(env, k, cur.val, cur.ver)) return out;
    await sleep(20 + Math.random() * 60);
  }
  fail('Busy, please try again.');
}
const tabKey = name => 'tab:' + name;

/* ---------------- people & sessions ---------------- */
async function meta(env) { const m = await getKV(env, 'meta'); if (!m) fail('Not set up yet.'); return m.val; }
async function people(env) { const p = await getKV(env, 'people'); return p ? p.val : []; }
function findPerson(list, name) { const n = String(name || '').trim().toLowerCase(); return list.find(p => p.name.toLowerCase() === n) || null; }

async function pwHash(pw, salt, pepper, rounds) {
  const k = await crypto.subtle.importKey('raw', te.encode(pepper), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  let h = salt + '|' + pw;
  for (let i = 0; i < rounds; i++) h = hex(await crypto.subtle.sign('HMAC', k, te.encode(h)));
  return h;
}
const isHashed = v => /^h1\$[0-9a-f]{32}\$[0-9a-f]{64}$/.test(v);
async function makeStored(pw, M) { const salt = rid(32); return 'h1$' + salt + '$' + await pwHash(pw, salt, M.pepper, M.rounds); }
async function checkPw(pw, stored, M) {
  if (!isHashed(stored)) return false;
  const [, salt, want] = stored.split('$');
  const got = await pwHash(String(pw), salt, M.pepper, M.rounds);
  let d = 0; for (let i = 0; i < want.length; i++) d |= got.charCodeAt(i) ^ want.charCodeAt(i);
  return d === 0;
}
function strongPassword() {
  const U = 'ABCDEFGHJKLMNPQRSTUVWXYZ', L = 'abcdefghijkmnopqrstuvwxyz', D = '23456789', S = '!#$%&*?@+', A = U + L + D + S;
  const r = n => { const b = new Uint32Array(1); crypto.getRandomValues(b); return b[0] % n; };
  const out = [U[r(U.length)], L[r(L.length)], D[r(D.length)], S[r(S.length)]];
  while (out.length < 16) out.push(A[r(A.length)]);
  for (let i = out.length - 1; i > 0; i--) { const j = r(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
  return out.join('');
}

async function auth(env, token) {
  if (!token || typeof token !== 'string' || token.length < 40 || token.length > 100) fail('SIGNED_OUT');
  const h = await sha(token);
  const row = await env.DB.prepare('SELECT v, exp FROM sessions WHERE h = ?').bind(h).first();
  if (!row || row.exp < Date.now()) { if (row) await env.DB.prepare('DELETE FROM sessions WHERE h = ?').bind(h).run(); fail('SIGNED_OUT'); }
  const s = await open(env, row.v);
  const p = findPerson(await people(env), s.name);
  if (!p || p.stored !== s.ph) { await env.DB.prepare('DELETE FROM sessions WHERE h = ?').bind(h).run(); fail('SIGNED_OUT'); }
  return p;
}
async function allowedTabs(env, p, M) {
  M = M || await meta(env);
  const all = M.order.filter(t => !M.hidden[t]);
  if (p.admin || p.tabs.includes('*')) return all;
  const want = p.tabs.map(t => t.trim().toLowerCase());
  return all.filter(t => want.includes(t.trim().toLowerCase()));
}
async function checkTab(env, p, tab) { if (!(await allowedTabs(env, p)).includes(tab)) fail('You do not have access to that tab.'); }
function requireAdmin(p) { if (!p.admin) fail('Admin only.'); }

/* ---------------- changes log ---------------- */
async function readChanges(env, where, limit) {
  const q = where === 'pending'
    ? env.DB.prepare("SELECT v FROM changes WHERE status = 'Pending' ORDER BY seq")
    : where === 'history'
      ? env.DB.prepare("SELECT v FROM changes WHERE status <> 'Pending' ORDER BY seq DESC LIMIT ?").bind(limit || 150)
      : env.DB.prepare('SELECT v FROM changes ORDER BY seq DESC LIMIT ?').bind(limit || 400);
  const { results } = await q.all();
  return Promise.all(results.map(r => open(env, r.v)));
}
async function getChange(env, id) {
  const r = await env.DB.prepare('SELECT v FROM changes WHERE id = ?').bind(id).first();
  return r ? open(env, r.v) : null;
}
async function putChange(env, c) {
  if (!c.seq) c.seq = Date.now() * 1000 + Math.floor(Math.random() * 1000);
  await env.DB.prepare('INSERT INTO changes (id, seq, status, v) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET status = excluded.status, v = excluded.v')
    .bind(c.id, c.seq, c.status, await seal(env, c)).run();
}

/* ---------------- numbers & formulas (like Excel: + - * / ^, brackets, SUM/MIN/MAX/AVERAGE) ---------------- */
function num(s) {
  s = String(s == null ? '' : s).trim(); if (s === '') return 0;
  const neg = /^\(.*\)$/.test(s); s = s.replace(/[£$€,\s()]/g, '');
  const pct = /%$/.test(s); if (pct) s = s.slice(0, -1);
  if (!/^[-+]?\d*\.?\d+$/.test(s)) return NaN;
  let n = +s; if (pct) n /= 100; return neg ? -n : n;
}
const isNumText = s => String(s).trim() !== '' && !isNaN(num(s));
function fmtLike(prev, n) {
  prev = String(prev || '');
  const sym = (/[£$€]/.exec(prev) || [''])[0];
  let dec = (/\.(\d+)/.exec(prev) || ['', ''])[1].length;
  if (!/\d/.test(prev)) dec = Number.isInteger(Math.round(n * 1e6) / 1e6) ? 0 : 2;
  const commas = /\d,\d/.test(prev);
  let s = Math.abs(n).toFixed(dec);
  if (commas) { const p = s.split('.'); p[0] = p[0].replace(/\B(?=(\d{3})+(?!\d))/g, ','); s = p.join('.'); }
  if (!dec && /\./.test(s)) s = String(+s);
  return (n < 0 ? '-' : '') + sym + s;
}
function evalF(f, disp) {
  const src = f.slice(1), toks = [];
  const re = /\s*(?:(\$?[A-Za-z]{1,3}\$?\d+)(?::(\$?[A-Za-z]{1,3}\$?\d+))?|(\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+)|([A-Za-z]+)\s*\(|([-+*\/(),^%]))/gy;
  let pos = 0, m;
  while (pos < src.length) {
    re.lastIndex = pos; m = re.exec(src);
    if (!m) { if (/^\s*$/.test(src.slice(pos))) break; return null; }
    pos = re.lastIndex;
    if (m[1] && m[2]) toks.push({ t: 'range', a: m[1], b: m[2] });
    else if (m[1]) toks.push({ t: 'ref', a: m[1] });
    else if (m[3]) toks.push({ t: 'num', v: +m[3] });
    else if (m[4]) toks.push({ t: 'fn', v: m[4].toUpperCase() });
    else toks.push({ t: 'op', v: m[5] });
  }
  const cell = (r, c) => (disp[r] && disp[r][c] != null) ? disp[r][c] : '';
  let i = 0;
  const peek = () => toks[i], eat = v => { if (toks[i] && toks[i].t === 'op' && toks[i].v === v) { i++; return true; } return false; };
  const bad = () => { throw 0; };
  function expr() { let v = term(); for (;;) { if (eat('+')) v += term(); else if (eat('-')) v -= term(); else return v; } }
  function term() { let v = pow(); for (;;) { if (eat('*')) v *= pow(); else if (eat('/')) { const d = pow(); if (d === 0) bad(); v /= d; } else return v; } }
  function pow() { let v = unary(); while (eat('^')) v = Math.pow(v, unary()); return v; }
  function unary() { if (eat('-')) return -unary(); if (eat('+')) return unary(); let v = prim(); while (eat('%')) v /= 100; return v; }
  function prim() {
    const k = toks[i++]; if (!k) bad();
    if (k.t === 'num') return k.v;
    if (k.t === 'ref') { const x = parseA1(k.a); const v = num(cell(x.r, x.c)); if (isNaN(v)) bad(); return v; }
    if (k.t === 'op' && k.v === '(') { const v = expr(); if (!eat(')')) bad(); return v; }
    if (k.t === 'fn') {
      const vals = [];
      if (!eat(')')) {
        do {
          const n = peek();
          if (n && n.t === 'range' && (toks[i + 1] && toks[i + 1].t === 'op' && (toks[i + 1].v === ',' || toks[i + 1].v === ')'))) {
            i++; const A = parseA1(n.a), B = parseA1(n.b);
            for (let r = Math.min(A.r, B.r); r <= Math.max(A.r, B.r); r++) for (let c = Math.min(A.c, B.c); c <= Math.max(A.c, B.c); c++) {
              const s = cell(r, c); if (s !== '' && isNumText(s)) vals.push(num(s));
            }
          } else if (n && n.t === 'ref' && (toks[i + 1] && toks[i + 1].t === 'op' && (toks[i + 1].v === ',' || toks[i + 1].v === ')'))) {
            i++; const x = parseA1(n.a), s = cell(x.r, x.c); if (s !== '' && isNumText(s)) vals.push(num(s));
          } else vals.push(expr());
        } while (eat(','));
        if (!eat(')')) bad();
      }
      const sum = vals.reduce((a, b) => a + b, 0);
      switch (k.v) {
        case 'SUM': return sum;
        case 'MIN': return vals.length ? Math.min(...vals) : 0;
        case 'MAX': return vals.length ? Math.max(...vals) : 0;
        case 'AVERAGE': if (!vals.length) bad(); return sum / vals.length;
        case 'ROUND': return vals.length ? Math.round(vals[0] * Math.pow(10, vals[1] || 0)) / Math.pow(10, vals[1] || 0) : 0;
        case 'ABS': return Math.abs(vals[0] || 0);
        default: bad();
      }
    }
    bad();
  }
  try { const v = expr(); if (i !== toks.length) return null; return isFinite(v) ? v : null; } catch (e) { return null; }
}
function recalc(T) {
  for (let pass = 0; pass < 8; pass++) {
    let any = false;
    for (let r = 0; r < T.f.length; r++) for (let c = 0; c < T.f[r].length; c++) {
      const f = T.f[r][c]; if (!f || f[0] !== '=') continue;
      if (f.trim() === '=') continue;
      const one = /^=\s*\+?\s*(\$?[A-Z]{1,3}\$?\d+)\s*$/i.exec(f);
      let s;
      if (one) { const x = parseA1(one[1]); s = (T.d[x.r] && T.d[x.r][x.c] != null) ? String(T.d[x.r][x.c]) : ''; }
      else { const v = evalF(f, T.d); s = v === null ? '#VALUE!' : fmtLike(T.d[r][c] === '#VALUE!' ? '' : T.d[r][c], v); }
      if (s !== T.d[r][c]) { T.d[r][c] = s; any = true; }
    }
    if (!any) break;
  }
}
// make sure the grid is at least r x c
function ensure(T, rows, cols) {
  const C = Math.max(cols, T.d[0] ? T.d[0].length : 0);
  const pad = (a, v) => { while (a.length < C) a.push(v); };
  for (const k of ['d', 'f', 'bg', 'color', 'bold', 'align']) {
    const fill = k === 'bg' ? '#ffffff' : k === 'color' ? '#000000' : k === 'bold' ? 'normal' : k === 'align' ? 'general' : '';
    while (T[k].length < rows) T[k].push([]);
    T[k].forEach(r => pad(r, fill));
  }
  while (T.widths.length < C) T.widths.push(100);
}
function lastUsed(T) {
  let lr = 0, lc = 0;
  for (let r = 0; r < T.d.length; r++) for (let c = 0; c < T.d[r].length; c++) if (T.d[r][c] !== '' || T.f[r][c]) { lr = Math.max(lr, r + 1); lc = Math.max(lc, c + 1); }
  return [lr, lc];
}
function setCell(T, r, c, text) {
  ensure(T, r + 1, c + 1);
  text = String(text == null ? '' : text).slice(0, 500);
  const t = text.trim();
  if (t[0] === '=') { T.f[r][c] = t.toUpperCase().replace(/^=/, '='); T.d[r][c] = T.d[r][c] || ''; }
  else {
    T.f[r][c] = '';
    const prev = T.d[r][c];
    T.d[r][c] = (isNumText(t) && /[£$€,]/.test(prev) && !/[£$€,]/.test(t)) ? fmtLike(prev, num(t)) : text;
  }
  recalc(T);
}

/* ---------------- where lines go (same rules as before) ---------------- */
function layout(T) {
  const [last, nc] = lastUsed(T);
  if (last < 1) return { item: 2, qty: 3, price: 4, total: 5, anchor: 0 };
  let L = null;
  for (let i = last - 1; i >= 0 && !L; i--) for (let j = 0; j < nc; j++) {
    const m = /^=\s*\$?([A-Z]+)\$?(\d+)\s*\*\s*\$?([A-Z]+)\$?(\d+)\s*$/i.exec(T.f[i][j] || '');
    if (m && +m[2] === i + 1 && +m[4] === i + 1) {
      const q = colNum(m[1]) + 1, p = colNum(m[3]) + 1, lo = Math.min(q, p); let item = Math.max(lo - 1, 1);
      for (let k = lo - 1; k >= 1; k--) { const v = T.d[i][k - 1]; if (v && String(v).trim() && !isNumText(v)) { item = k; break; } }
      L = { item, qty: q, price: p, total: j + 1 }; break;
    }
  }
  if (!L) for (let r = 0; r < Math.min(last, 60) && !L; r++) for (let c = 0; c < nc; c++) {
    const h = String(T.d[r][c]).trim().toUpperCase();
    if (h === 'QTY' || h === 'QUANTITY') { const qc = c + 1; L = { item: Math.max(qc - 1, 1), qty: qc, price: qc + 1, total: qc + 2 }; break; }
  }
  if (!L) L = { item: 2, qty: 3, price: 4, total: 5 };
  L.anchor = 0;
  for (let a = last - 1; a >= 0; a--) {
    const it = T.d[a][L.item - 1], qv = T.d[a][L.qty - 1];
    if (it && String(it).trim() && !isNumText(it) && isNumText(qv) && !T.f[a][L.qty - 1]) { L.anchor = a + 1; break; }
  }
  if (!L.anchor) L.anchor = last;
  return L;
}
// shift formula references when a row is inserted at 0-based row `at` (rows >= at move down)
function shiftRefs(f, at) {
  const R = at + 1;
  return f.replace(/(\$?)([A-Z]{1,3})(\$?)(\d+)(?::(\$?)([A-Z]{1,3})(\$?)(\d+))?/g, (all, d1, c1, d2, r1, d3, c2, d4, r2) => {
    r1 = +r1;
    if (c2 === undefined) return d1 + c1 + d2 + (r1 >= R ? r1 + 1 : r1);
    r2 = +r2;
    const a = r1 >= R ? r1 + 1 : r1, b = r2 >= R ? r2 + 1 : r2;
    return d1 + c1 + d2 + a + ':' + d3 + c2 + d4 + b;
  });
}
function insertRow(T, at) {
  ensure(T, at, 1);
  const C = T.d[0].length;
  T.d.splice(at, 0, Array(C).fill(''));
  T.f.splice(at, 0, Array(C).fill(''));
  T.bg.splice(at, 0, Array(C).fill('#ffffff'));
  T.color.splice(at, 0, Array(C).fill('#000000'));
  T.bold.splice(at, 0, Array(C).fill('normal'));
  T.align.splice(at, 0, Array(C).fill('general'));
  for (const row of T.f) for (let c = 0; c < row.length; c++) if (row[c]) row[c] = shiftRefs(row[c], at);
}
function addLine(T, data, price) {
  const L = layout(T), row = L.anchor; // 0-based index of the new row
  insertRow(T, row);
  ensure(T, row + 1, Math.max(L.item, L.qty, L.price, L.total));
  // copy the look of the line above
  if (row > 0) for (const k of ['bg', 'color', 'bold', 'align']) T[k][row] = T[k][row - 1].slice();
  T.d[row][L.item - 1] = data.item;
  T.d[row][L.qty - 1] = String(Number(data.qty));
  const pr = (price === null || price === undefined || String(price).trim() === '') ? null : num(price);
  const prevPrice = row > 0 ? T.d[row - 1][L.price - 1] : '';
  if (pr !== null && !isNaN(pr)) T.d[row][L.price - 1] = fmtLike(prevPrice, pr);
  if (L.total && ![L.qty, L.price, L.item].includes(L.total)) T.f[row][L.total - 1] = '=' + colName(L.qty - 1) + (row + 1) + '*' + colName(L.price - 1) + (row + 1);
  recalc(T);
  return { row, where: 'Row ' + (row + 1), summary: data.item + ' x ' + data.qty + (pr !== null && !isNaN(pr) ? ' @ ' + pr : '') };
}
function lastPrice(T, L, item) {
  const want = String(item).trim().toUpperCase();
  for (let i = T.d.length - 1; i >= 0; i--) if (String(T.d[i][L.item - 1] || '').trim().toUpperCase() === want && isNumText(T.d[i][L.price - 1])) return num(T.d[i][L.price - 1]);
  return '';
}

/* ---------------- API ---------------- */
async function meOf(env, p) {
  const tabs = await allowedTabs(env, p);
  const out = { name: p.name, admin: p.admin, tabs };
  if (p.admin) {
    const pend = await readChanges(env, 'pending'); const by = {};
    pend.forEach(c => by[c.tab] = (by[c.tab] || 0) + 1);
    out.pending = pend.length; out.pendingByTab = by;
  }
  return out;
}
async function tabOut(env, p, tab) {
  await checkTab(env, p, tab);
  const rec = await getKV(env, tabKey(tab)); if (!rec) fail('Tab not found.');
  const T = rec.val, [lr, lc] = lastUsed(T);
  ensure(T, lr + EXTRA_ROWS, Math.max(lc + 2, MIN_COLS));
  const L = layout(T);
  const items = {};
  for (let r = T.d.length - 1; r >= 0 && Object.keys(items).length < 80; r--) {
    const it = String(T.d[r][L.item - 1] || '').trim();
    if (it && !/^-?[\d.,£$€]+$/.test(it) && it.length < 40 && !/^total$/i.test(it)) items[it.toUpperCase()] = it;
  }
  const all = (await readChanges(env, 'pending')).filter(c => c.tab === tab);
  let mine = [];
  if (!p.admin) mine = (await readChanges(env, 'all', 400)).filter(c => c.tab === tab && c.who === p.name).slice(0, 40);
  return {
    tab, values: T.d, formulas: p.admin ? T.f : T.f.map(r => r.map(f => f ? '=' : '')),
    bg: T.bg, color: T.color, bold: T.bold, align: T.align, widths: T.widths, frozenRows: T.frozenRows || 0, frozenCols: T.frozenCols || 0,
    layout: L, items: Object.values(items), pending: all, mine
  };
}

const API = {
  async apiLogin(env, name, password, tab) {
    const nkey = await sha('n|' + String(name || '').trim().toLowerCase());
    const tr = await env.DB.prepare('SELECT n, until FROM tries WHERE h = ?').bind(nkey).first();
    if (tr && tr.n >= MAX_TRIES && tr.until > Date.now()) fail('Too many wrong tries. Wait ' + LOCK_MIN + ' minutes and try again.');
    const M = await meta(env);
    const p = findPerson(await people(env), name);
    if (!p || !(await checkPw(password, p.stored, M))) {
      const n = (tr && tr.until > Date.now()) ? tr.n + 1 : 1;
      await env.DB.prepare('INSERT INTO tries (h, n, until) VALUES (?, ?, ?) ON CONFLICT(h) DO UPDATE SET n = excluded.n, until = excluded.until').bind(nkey, n, Date.now() + LOCK_MIN * 60000).run();
      await sleep(700);
      fail('Wrong name or password.');
    }
    if (tr) await env.DB.prepare('DELETE FROM tries WHERE h = ?').bind(nkey).run();
    const token = hex(crypto.getRandomValues(new Uint8Array(32)));
    const exp = Date.now() + SESSION_DAYS * 864e5;
    await env.DB.prepare('INSERT INTO sessions (h, v, exp) VALUES (?, ?, ?)').bind(await sha(token), await seal(env, { name: p.name, ph: p.stored }), exp).run();
    const me = await meOf(env, p);
    const t = me.tabs.includes(tab) ? tab : me.tabs[0];
    return { token, me, tab: t ? await tabOut(env, p, t) : null };
  },
  async apiLogout(env, token) { if (token) await env.DB.prepare('DELETE FROM sessions WHERE h = ?').bind(await sha(String(token))).run(); return true; },
  async apiMe(env, token) { return meOf(env, await auth(env, token)); },
  async apiBoot(env, token, tab) {
    const p = await auth(env, token), me = await meOf(env, p);
    const t = me.tabs.includes(tab) ? tab : me.tabs[0];
    return { me, tab: t ? await tabOut(env, p, t) : null };
  },
  async apiGetTab(env, token, tab) { return tabOut(env, await auth(env, token), tab); },

  async apiEdit(env, token, tab, ref, newValue) {
    const p = await auth(env, token);
    await checkTab(env, p, tab);
    const x = parseA1(ref); if (!x || !/^[A-Z]{1,3}\d{1,6}$/.test(String(ref))) fail('Bad cell.');
    newValue = String(newValue == null ? '' : newValue).slice(0, 500);
    if (p.admin) {
      let before = '';
      const T = await mutate(env, tabKey(tab), T => { ensure(T, x.r + 1, x.c + 1); before = T.f[x.r][x.c] || T.d[x.r][x.c]; setCell(T, x.r, x.c, newValue); return T; });
      await putChange(env, { id: rid(), when: nowStr(), who: p.name, tab, cell: ref, before, asked: newValue, status: 'Admin edit', final: newValue, reviewed: nowStr(), note: '', data: null });
      const [lr, lc] = lastUsed(T);
      return { ok: true, direct: true, values: T.d.slice(0, lr).map(r => r.slice(0, lc)), formula: T.f[x.r][x.c] };
    }
    const rec = await getKV(env, tabKey(tab)); const T = rec.val; ensure(T, x.r + 1, x.c + 1);
    if (T.f[x.r][x.c]) fail('This box is worked out automatically, so it can\'t be changed.');
    if (newValue.trim()[0] === '=') fail('Formulas can only be added by the admin.');
    const before = T.d[x.r][x.c];
    const existing = (await readChanges(env, 'pending')).filter(c => c.tab === tab && c.cell === ref && c.who === p.name).pop();
    if (existing) { existing.when = nowStr(); existing.asked = newValue; await putChange(env, existing); return { ok: true, direct: false, id: existing.id, before: existing.before }; }
    const c = { id: rid(), when: nowStr(), who: p.name, tab, cell: ref, before, asked: newValue, status: 'Pending', final: '', reviewed: '', note: '', data: null };
    await putChange(env, c);
    return { ok: true, direct: false, id: c.id, before };
  },

  async apiAddLine(env, token, tab, item, qty) {
    const p = await auth(env, token);
    await checkTab(env, p, tab);
    item = String(item || '').trim().slice(0, 120).replace(/^=+/, '');
    const q = Number(String(qty).replace(/,/g, ''));
    if (!item) fail('Type what it is.');
    if (!(q > 0) || q > 100000) fail('Quantity needs to be a number.');
    const data = { type: 'line', item, qty: q };
    if (p.admin) {
      const res = await mutate(env, tabKey(tab), T => addLine(T, data, null));
      await shiftPending(env, tab, res.row);
      await putChange(env, { id: rid(), when: nowStr(), who: p.name, tab, cell: res.where, before: '', asked: item + ' x ' + q, status: 'Admin edit', final: res.summary, reviewed: nowStr(), note: '', data });
      return { ok: true, direct: true };
    }
    const c = { id: rid(), when: nowStr(), who: p.name, tab, cell: 'New line', before: '', asked: item + ' x ' + q, status: 'Pending', final: '', reviewed: '', note: '', data };
    await putChange(env, c);
    return { ok: true, direct: false, id: c.id };
  },

  async apiCancelMine(env, token, id) {
    const p = await auth(env, token);
    const c = await getChange(env, String(id));
    if (!c || c.who !== p.name || c.status !== 'Pending') fail('That change can\'t be cancelled.');
    c.status = 'Cancelled'; c.reviewed = nowStr(); await putChange(env, c);
    return true;
  },

  async apiChanges(env, token, which) {
    requireAdmin(await auth(env, token));
    const list = which === 'history' ? await readChanges(env, 'history', 150) : await readChanges(env, 'pending');
    const tabs = {};
    for (const c of list) {
      if (!tabs[c.tab]) { const r = await getKV(env, tabKey(c.tab)); tabs[c.tab] = r ? r.val : null; }
      const T = tabs[c.tab]; if (!T) continue;
      if (c.data && c.data.type === 'line') { if (which !== 'history') c.suggest = lastPrice(T, layout(T), c.data.item); continue; }
      const x = parseA1(c.cell); c.current = x && T.d[x.r] ? (T.d[x.r][x.c] || '') : '';
    }
    return list;
  },

  async apiReview(env, token, id, action, fixed, note) {
    const admin = await auth(env, token); requireAdmin(admin);
    const c = await getChange(env, String(id));
    if (!c) fail('Change not found.');
    if (c.status !== 'Pending') fail('Already ' + c.status.toLowerCase() + '.');
    note = String(note || '').slice(0, 300);
    if (action === 'reject') { Object.assign(c, { status: 'Rejected', final: '', reviewed: nowStr(), note }); await putChange(env, c); return true; }
    if (c.data && c.data.type === 'line') {
      const d = { type: 'line', item: c.data.item, qty: c.data.qty }; let price = null;
      if (fixed && typeof fixed === 'object') {
        if (String(fixed.item || '').trim()) d.item = String(fixed.item).trim().slice(0, 120);
        if (Number(fixed.qty) > 0) d.qty = Number(fixed.qty);
        price = fixed.price;
      }
      const res = await mutate(env, tabKey(c.tab), T => addLine(T, d, price));
      await shiftPending(env, c.tab, res.row);
      const changed = d.item !== c.data.item || d.qty !== c.data.qty;
      Object.assign(c, { cell: res.where, status: changed ? 'Approved (fixed)' : 'Approved', final: res.summary, reviewed: nowStr(), note });
      await putChange(env, c); return true;
    }
    const finalValue = (fixed === undefined || fixed === null) ? c.asked : String(fixed);
    const x = parseA1(c.cell); if (!x) fail('Bad cell.');
    await mutate(env, tabKey(c.tab), T => { setCell(T, x.r, x.c, finalValue); });
    Object.assign(c, { status: finalValue === c.asked ? 'Approved' : 'Approved (fixed)', final: finalValue, reviewed: nowStr(), note });
    await putChange(env, c); return true;
  },

  async apiApproveAll(env, token, ids) {
    let done = 0; const failed = [];
    for (const id of (Array.isArray(ids) ? ids : []).slice(0, 200)) {
      try { await API.apiReview(env, token, id, 'approve'); done++; } catch (e) { if (e.message === 'SIGNED_OUT' || e.message === 'Admin only.') throw e; failed.push(id + ': ' + e.message); }
    }
    return { done, failed };
  },

  async apiPeople(env, token) {
    requireAdmin(await auth(env, token));
    const M = await meta(env);
    return { people: (await people(env)).map((x, i) => ({ row: i + 1, name: x.name, tabs: x.tabs, admin: x.admin })), tabs: M.order.filter(t => !M.hidden[t]) };
  },
  async apiSavePerson(env, token, person) {
    requireAdmin(await auth(env, token));
    person = person || {};
    const M = await meta(env);
    const name = String(person.name || '').trim().slice(0, 40);
    if (!name) fail('Name is needed.');
    let plain = null;
    const res = await mutate(env, 'people', async list => {
      const idx = person.row ? person.row - 1 : -1, target = idx >= 0 ? list[idx] : null;
      if (person.row && !target) fail('Not found.');
      if (list.some((x, i) => x.name.toLowerCase() === name.toLowerCase() && i !== idx)) fail('Someone called "' + name + '" already exists.');
      if (target && target.admin && !person.admin && list.filter(x => x.admin).length === 1) fail('You need at least one admin.');
      if (person.newPassword === 'auto' || !target) plain = strongPassword();
      else if (person.newPassword) { plain = String(person.newPassword); if (plain.length < MIN_PW) fail('Password needs at least ' + MIN_PW + ' characters.'); }
      const rec = { name, stored: plain ? await makeStored(plain, M) : target.stored, tabs: person.admin ? ['*'] : (Array.isArray(person.tabs) ? person.tabs.map(String) : []), admin: !!person.admin };
      if (target) list[idx] = rec; else list.push(rec);
      return { ok: true, name, password: plain };
    });
    return res;
  },
  async apiDeletePerson(env, token, row) {
    const admin = await auth(env, token); requireAdmin(admin);
    return mutate(env, 'people', list => {
      const t = list[row - 1]; if (!t) fail('Not found.');
      if (t.name === admin.name) fail('You can\'t remove yourself.');
      list.splice(row - 1, 1); return true;
    });
  },
  async apiAddTab(env, token, name) {
    requireAdmin(await auth(env, token));
    name = String(name || '').trim().slice(0, 60);
    if (!name || /^_/.test(name)) fail('Give the tab a name.');
    await mutate(env, 'meta', async M => {
      if (M.order.some(t => t.toLowerCase() === name.toLowerCase())) fail('That tab already exists.');
      M.order.push(name);
      await putKV(env, tabKey(name), blankTab(), undefined);
    });
    return true;
  }
};
function blankTab() { const T = { d: [[]], f: [[]], bg: [[]], color: [[]], bold: [[]], align: [[]], widths: [] }; ensure(T, 30, 10); return T; }

// keep waiting single-box changes pointing at the same boxes after rows move down
async function shiftPending(env, tab, at) {
  for (const c of await readChanges(env, 'pending')) {
    if (c.tab !== tab) continue;
    const x = parseA1(c.cell);
    if (x && x.r >= at) { c.cell = a1(x.r + 1, x.c); await putChange(env, c); }
  }
}

/* ---------------- one-time copy from Google ---------------- */
async function importFromGoogle(env) {
  const r = await fetch(env.GAS_URL, { method: 'POST', redirect: 'follow', headers: { 'Content-Type': 'text/plain' }, body: JSON.stringify({ fn: 'apiExport', args: [env.IMPORT_KEY] }) });
  const j = await r.json(); if (!j.ok) throw new Error('Google said: ' + j.error);
  return loadExport(env, j.result);
}
async function loadPart(env, q) {
  if (q.part === 'tab') {
    const t = q.tab;
    const T = { d: t.display, f: t.formulas, bg: t.bg, color: t.color, bold: t.bold, align: t.align, widths: t.widths, frozenRows: t.frozenRows, frozenCols: t.frozenCols };
    await putKV(env, tabKey(t.name), T, undefined);
    return { tab: t.name };
  }
  if (q.part === 'rest') {
    const X = q.rest;
    await putKV(env, 'meta', { order: X.order, hidden: X.hidden || {}, pepper: X.pepper, rounds: X.rounds || 400, importedAt: X.at }, undefined);
    await putKV(env, 'people', X.people.map(p => ({ name: p.name, stored: p.stored, tabs: p.tabs, admin: !!p.admin })), undefined);
    await env.DB.prepare('DELETE FROM changes').run();
    let seq = 1;
    for (const c of X.changes) { c.seq = seq++; if (!c.id) c.id = rid(); await putChange(env, c); }
    return { tabs: X.order.length, people: X.people.length, changes: X.changes.length };
  }
  fail('Bad part.');
}
async function loadExport(env, X) {
  await ready(env);
  const order = [], hidden = {};
  for (const t of X.tabs) {
    order.push(t.name); if (t.hidden) hidden[t.name] = true;
    const T = { d: t.display, f: t.formulas, bg: t.bg, color: t.color, bold: t.bold, align: t.align, widths: t.widths, frozenRows: t.frozenRows, frozenCols: t.frozenCols };
    await putKV(env, tabKey(t.name), T, undefined);
  }
  await putKV(env, 'meta', { order, hidden, pepper: X.pepper, rounds: X.rounds || 400, importedAt: X.at }, undefined);
  await putKV(env, 'people', X.people.map(p => ({ name: p.name, stored: p.stored, tabs: p.tabs, admin: !!p.admin })), undefined);
  await env.DB.prepare('DELETE FROM changes').run();
  let seq = 1;
  for (const c of X.changes) { c.seq = seq++; if (!c.id) c.id = rid(); await putChange(env, c); }
  return { tabs: order.length, people: X.people.length, changes: X.changes.length };
}

/* ---------------- web ---------------- */
function cors(req, env) {
  const o = req.headers.get('Origin') || '';
  const allow = String(env.ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  return allow.includes(o) ? { 'Access-Control-Allow-Origin': o, 'Vary': 'Origin' } : {};
}
const SEC = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
function json(obj, extra) { return new Response(JSON.stringify(obj), { headers: { 'Content-Type': 'application/json', ...SEC, ...extra } }); }

export default {
  async fetch(req, env) {
    const url = new URL(req.url), C = cors(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: { ...C, 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'Content-Type, X-Import-Key', 'Access-Control-Max-Age': '86400' } });
    if (req.method === 'POST' && url.pathname === '/admin/import') {
      if (!env.IMPORT_KEY || req.headers.get('X-Import-Key') !== env.IMPORT_KEY) { await sleep(1500); return new Response('No', { status: 403 }); }
      try { await ready(env); return json({ ok: true, result: await importFromGoogle(env) }); } catch (e) { return json({ ok: false, error: String(e.message || e) }); }
    }
    if (req.method === 'POST' && url.pathname === '/admin/load') {
      if (!env.IMPORT_KEY || req.headers.get('X-Import-Key') !== env.IMPORT_KEY) { await sleep(1500); return new Response('No', { status: 403 }); }
      try { await ready(env); return json({ ok: true, result: await loadPart(env, await req.json()) }, C); } catch (e) { return json({ ok: false, error: String(e.message || e) }, C); }
    }
    if (req.method !== 'POST' || url.pathname !== '/') return new Response('Not found', { status: 404, headers: SEC });
    let out;
    try {
      await ready(env);
      const body = await req.text(); if (body.length > 200000) fail('Too big.');
      const q = JSON.parse(body || '{}');
      const fn = Object.prototype.hasOwnProperty.call(API, q.fn) ? API[q.fn] : null;
      if (!fn) fail('Unknown request.');
      const args = Array.isArray(q.args) ? q.args.slice(0, 6) : [];
      out = { ok: true, result: await fn(env, ...args) };
    } catch (e) {
      out = { ok: false, error: e.user ? e.message : 'Something went wrong.' };
      if (!e.user) console.error(e);
    }
    return json(out, C);
  }
};

export { loadExport as _loadExport };
