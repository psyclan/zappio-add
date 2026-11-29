#!/usr/bin/env node
/* Zappio hemma – passes IPTV video from http to https for Zappio in the car (and other browsers).
   Runs on your own server at home (LXC on Proxmox). Reached from outside with Tailscale Funnel.

   Security:
   - Every stream link is signed with a secret key (HMAC-SHA256). The key exists only here and in the car
     (it travels in the pairing link's "#", which browsers never send to any server). Without a valid
     signature the service answers 403 – nobody else can use your connection.
   - Only public internet addresses are fetched. Addresses in your home network, the server itself and
     Tailscale are refused, also after redirects and DNS lookups (no way into your LAN).
   - Nothing is logged about what is watched, and logins in the links are never written anywhere.
   - The admin page (pairing QR) listens on a separate port that Funnel does not publish. */
import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const VERSION = '0.1.4';
const HERE = path.dirname(fileURLToPath(import.meta.url));
const DIR = process.env.ZH_DIR || '/var/lib/zappio-home';
const PORT = +(process.env.ZH_PORT || 8780);
const ADMIN_PORT = +(process.env.ZH_ADMIN_PORT || 8781);
const ALLOW_PRIVATE = process.env.ZH_ALLOW_PRIVATE === '1'; // tests only
const PAGE = process.env.ZH_PAGE || 'https://zappio-api.andreas-9ac.workers.dev/app/';
const MAX_STREAMS = +(process.env.ZH_MAX_STREAMS || 6);
const MAX_LIST = 4 * 1024 * 1024;
const UA = 'VLC/3.0.20 LibVLC/3.0.20';

/* ---------- Key ---------- */
const b64u = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const CONF = path.join(DIR, 'config.json');
function loadConf() {
  try { const c = JSON.parse(fs.readFileSync(CONF, 'utf8')); if (c.key && unb64u(c.key).length === 32) return c; } catch (e) {}
  const c = { key: b64u(crypto.randomBytes(32)), created: new Date().toISOString() };
  saveConf(c);
  return c;
}
function saveConf(c) { fs.mkdirSync(DIR, { recursive: true, mode: 0o700 }); fs.writeFileSync(CONF + '.tmp', JSON.stringify(c, null, 2), { mode: 0o600 }); fs.renameSync(CONF + '.tmp', CONF); }
let conf = loadConf(), KEY = unb64u(conf.key);
export const sign = (url, key = KEY) => b64u(crypto.createHmac('sha256', key).update('v1|' + url).digest()).slice(0, 32);
function safeEq(a, b) { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); }
const extOf = (u) => { const m = /\.(m3u8?|ts|mp4|m4s|aac|vtt|key|mkv)(?:$|\?)/i.exec(new URL(u).pathname + '?'); return m ? m[1].toLowerCase() : 'bin'; };
export const proxied = (url, key = KEY) => '/v1/p/' + sign(url, key) + '/' + b64u(url) + '/s.' + extOf(url);

/* ---------- Only public addresses ---------- */
function privateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19)) || a >= 224;
  }
  const s = ip.toLowerCase();
  if (s.startsWith('::ffff:')) return privateIp(s.slice(7));
  return s === '::' || s === '::1' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe8') || s.startsWith('fe9') || s.startsWith('fea') || s.startsWith('feb') || s.startsWith('ff') || s.startsWith('64:ff9b');
}
// Used as the socket's DNS lookup, so the address that is checked is the one that is connected to
function guardedLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
    if (err) return cb(err);
    const ok = addrs.filter((a) => ALLOW_PRIVATE || !privateIp(a.address));
    if (!ok.length) return cb(Object.assign(new Error('blocked address'), { code: 'EBLOCKED' }));
    if (opts && opts.all) return cb(null, ok);
    cb(null, ok[0].address, ok[0].family);
  });
}

/* ---------- Upstream ---------- */
function get(url, headers, hops = 0) {
  return new Promise((resolve, reject) => {
    let u; try { u = new URL(url); } catch (e) { return reject(Object.assign(new Error('bad url'), { status: 400 })); }
    if (!/^https?:$/.test(u.protocol)) return reject(Object.assign(new Error('bad scheme'), { status: 400 }));
    if (net.isIP(u.hostname.replace(/^\[|\]$/g, '')) && !ALLOW_PRIVATE && privateIp(u.hostname.replace(/^\[|\]$/g, ''))) return reject(Object.assign(new Error('blocked'), { status: 403 }));
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(u, { method: 'GET', headers: { 'user-agent': UA, accept: '*/*', ...headers }, lookup: guardedLookup, timeout: 15000 }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location) {
        res.resume();
        if (hops >= 5) return reject(Object.assign(new Error('too many redirects'), { status: 508 }));
        let next; try { next = new URL(res.headers.location, u).href; } catch (e) { return reject(Object.assign(new Error('bad redirect'), { status: 502 })); }
        return get(next, headers, hops + 1).then(resolve, reject);
      }
      res.finalUrl = u.href;
      resolve(res);
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { status: 504 })));
    req.on('error', (e) => reject(Object.assign(e, { status: e.status || (e.code === 'EBLOCKED' ? 403 : 502) })));
    req.end();
  });
}

/* ---------- Playlists: every link becomes a signed link back to this service ---------- */
export function rewrite(text, base, key = KEY) {
  const abs = (s) => { try { const u = new URL(s.trim(), base); return /^https?:$/.test(u.protocol) ? proxied(u.href, key) : s; } catch (e) { return s; } };
  return text.split(/\r?\n/).map((l) => {
    if (!l.trim()) return l;
    if (l[0] !== '#') return abs(l);
    return l.replace(/URI="([^"]+)"/g, (m, s) => 'URI="' + abs(s) + '"');
  }).join('\n');
}

/* ---------- Log: one line per request – status, time and the server's address only (never the path, which holds the login) ---------- */
const hostOf = (u) => { try { return new URL(u).host; } catch (e) { return '?'; } };
function log(...a) { if (process.env.ZH_QUIET !== '1') console.log(...a); }

/* ---------- Service ---------- */
let active = 0;
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'range', 'access-control-expose-headers': 'content-length, content-range, content-type', 'cross-origin-resource-policy': 'cross-origin' };
function send(res, status, body, type) { res.writeHead(status, { ...CORS, 'content-type': type || 'text/plain; charset=utf-8', 'cache-control': 'no-store' }); res.end(body); }

async function handle(req, res) {
  if (req.method === 'OPTIONS') { res.writeHead(204, { ...CORS, 'access-control-allow-methods': 'GET, OPTIONS', 'access-control-max-age': '86400' }); return res.end(); }
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, 'method');
  const p = (req.url || '/').split('?')[0];
  if (p === '/v1/health') return send(res, 200, JSON.stringify({ ok: true, app: 'zappio-home', version: VERSION, streams: active }), 'application/json');
  // A signed check, so the car can see that it has the right key
  const ping = /^\/v1\/ping\/([\w-]{32})$/.exec(p);
  if (ping) log('ping', safeEq(ping[1], sign('ping')) ? 'ok' : 'fel nyckel', req.headers.origin || '-');
  if (ping) return send(res, safeEq(ping[1], sign('ping')) ? 200 : 403, safeEq(ping[1], sign('ping')) ? '{"ok":true}' : '{"ok":false}', 'application/json');
  const m = /^\/v1\/p\/([\w-]{32})\/([\w-]+)(?:\/[\w.-]*)?$/.exec(p);
  if (!m) return send(res, 404, 'not found');
  let url; try { url = unb64u(m[2]).toString('utf8'); } catch (e) { return send(res, 400, 'bad'); }
  const t0 = Date.now(), kind = (/\.(\w+)$/.exec(p) || [0, '?'])[1];
  if (!safeEq(m[1], sign(url))) { log('p 403 fel signatur', kind, req.headers.origin || '-'); return send(res, 403, 'bad signature'); }
  if (active >= MAX_STREAMS) { log('p 429 upptagen', kind); return send(res, 429, 'busy'); }
  active++;
  let up = null, done = false;
  const finish = () => { if (!done) { done = true; active--; } };
  res.on('close', () => { finish(); if (up) up.destroy(); });
  try {
    const hdr = {}; if (req.headers.range) hdr.range = req.headers.range;
    up = await get(url, hdr);
    log('p', up.statusCode, kind, hostOf(url) + (hostOf(up.finalUrl) !== hostOf(url) ? ' → ' + hostOf(up.finalUrl) : ''), String(up.headers['content-type'] || '-').split(';')[0], (Date.now() - t0) + 'ms', req.headers.origin || '-');
    if (res.destroyed) { log('p klienten gick innan svaret', kind); up.destroy(); return; }
    // Browsers hide 407 (and some 401) as a plain network error – pass it on as a readable error instead
    if (up.statusCode === 407 || up.statusCode === 401) { up.resume(); finish(); return send(res, 502, 'upstream ' + up.statusCode); }
    const ct = String(up.headers['content-type'] || '');
    const isList = /mpegurl/i.test(ct) || /\.m3u8?$/i.test(new URL(up.finalUrl).pathname);
    if (isList && up.statusCode < 400) {
      const chunks = []; let n = 0;
      for await (const c of up) { n += c.length; if (n > MAX_LIST) throw Object.assign(new Error('list too large'), { status: 502 }); chunks.push(c); }
      const out = rewrite(Buffer.concat(chunks).toString('utf8'), up.finalUrl);
      res.writeHead(up.statusCode, { ...CORS, 'content-type': 'application/vnd.apple.mpegurl', 'cache-control': 'no-store' });
      return res.end(req.method === 'HEAD' ? undefined : out);
    }
    const h = { ...CORS, 'cache-control': 'no-store' };
    for (const k of ['content-type', 'content-length', 'content-range', 'accept-ranges']) if (up.headers[k]) h[k] = up.headers[k];
    if (/\.ts$/i.test(new URL(up.finalUrl).pathname) && !/video|mp2t/i.test(ct)) h['content-type'] = 'video/mp2t';
    res.writeHead(up.statusCode, h);
    if (req.method === 'HEAD') { up.destroy(); return res.end(); }
    up.pipe(res);
    up.on('error', () => res.destroy());
  } catch (e) {
    log('p fel', kind, hostOf(url), e.status || '-', e.code || e.message, (Date.now() - t0) + 'ms');
    if (!res.headersSent) send(res, e.status || 502, String(e.status === 403 ? 'blocked' : (e.code || e.message || 'error')));
    else res.destroy();
    finish();
  }
}

/* ---------- Admin page (only on the home network – Funnel publishes port 8780, not this one) ---------- */
function tsName() {
  // Written by "zappio-home setup" (as root) – the service itself runs without rights to Tailscale
  try { const n = fs.readFileSync(path.join(DIR, 'ts-name'), 'utf8').trim(); if (/^[\w.-]+\.ts\.net$/.test(n)) return Promise.resolve(n); } catch (e) {}
  return new Promise((r) => execFile('tailscale', ['status', '--json'], { timeout: 4000 }, (err, out) => {
    if (err) return r('');
    try { const j = JSON.parse(out); r(String((j.Self && j.Self.DNSName) || '').replace(/\.$/, '')); } catch (e) { r(''); }
  }));
}
export async function pairLink() { const n = await tsName(); return n ? PAGE + '#home=' + encodeURIComponent('https://' + n) + '&hk=' + conf.key : ''; }
async function admin(req, res) {
  if (req.headers['tailscale-funnel-request']) return send(res, 404, 'not found');
  // Only an IP address, a .local/.lan name or the container's name – stops other web pages from reaching
  // this page through DNS rebinding, and from changing the key with a hidden form (CSRF)
  const host = String(req.headers.host || '').replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
  if (!(net.isIP(host) || /^(localhost|zappio-home)$/i.test(host) || /\.(local|lan|home\.arpa)$/i.test(host))) return send(res, 403, 'forbidden');
  const p = (req.url || '/').split('?')[0];
  if (req.method === 'POST' && req.headers.origin && req.headers.origin !== 'null') {
    let oh = ''; try { oh = new URL(req.headers.origin).host; } catch (e) {}
    if (oh !== req.headers.host) return send(res, 403, 'forbidden');
  }
  if (req.method === 'POST' && p === '/rotate') {
    conf = { key: b64u(crypto.randomBytes(32)), created: new Date().toISOString() }; saveConf(conf); KEY = unb64u(conf.key);
    res.writeHead(303, { location: '/' }); return res.end();
  }
  if (p !== '/') return send(res, 404, 'not found');
  const link = await pairLink();
  let html = fs.readFileSync(path.join(HERE, 'admin.html'), 'utf8');
  html = html.replace('__DATA__', JSON.stringify({ link, version: VERSION, streams: active, name: (link.match(/home=([^&]+)/) || [])[1] ? decodeURIComponent(link.match(/home=([^&]+)/)[1]) : '' }).replace(/</g, '\\u003c'));
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-frame-options': 'DENY', 'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'" });
  res.end(html);
}

/* ---------- "zappio-home test": which app names does the provider let in? Prints status codes only ---------- */
const TEST_UAS = { VLC: UA, Samsung: 'Mozilla/5.0 (SMART-TV; LINUX; Tizen 5.5) AppleWebKit/537.36 (KHTML, like Gecko) 69.0.3497.106.1/5.5 TV Safari/537.36', TiviMate: 'TiviMate/5.1.6 (Android 11)', Smarters: 'IPTVSmartersPlayer', okhttp: 'okhttp/4.9.0', Chrome: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', ingen: '' };
function rawGet(url, ua) {
  return new Promise((ok) => {
    const u = new URL(url), mod = u.protocol === 'https:' ? https : http;
    const q = mod.get(u, { headers: ua ? { 'user-agent': ua } : {}, timeout: 10000 }, (r) => {
      let n = 0, done = false;
      const fin = () => { if (done) return; done = true; ok({ status: r.statusCode, server: r.headers.server || '-', to: r.headers.location ? new URL(r.headers.location, u).host : '', proxyAuth: !!r.headers['proxy-authenticate'], bytes: n, body: '' }); };
      r.on('data', (c) => { n += c.length; if (n > 2000) r.destroy(); });
      r.on('end', fin); r.on('close', fin);
    });
    q.on('error', (x) => ok({ error: x.code || x.message }));
    q.on('timeout', () => q.destroy(Object.assign(new Error('timeout'), { code: 'TIMEOUT' })));
  });
}
async function uaTest() {
  const S = (process.env.S || '').replace(/\/+$/, ''), U = process.env.U || '', P = process.env.P || '', e = encodeURIComponent;
  if (!S || !U || !P) { console.log('Saknar server, användare eller lösen.'); return; }
  let id = '', list = null;
  const getJson = (url, ua) => new Promise((ok) => (url.startsWith('https') ? https : http).get(url, { headers: ua ? { 'user-agent': ua } : {}, timeout: 15000 }, (r) => { const b = []; r.on('data', (c) => b.push(c)); r.on('end', () => { try { ok({ status: r.statusCode, json: JSON.parse(Buffer.concat(b).toString()) }); } catch (x) { ok({ status: r.statusCode }); } }); }).on('error', (x) => ok({ error: x.code || x.message })));
  console.log('-- Inloggning (API) per programnamn --');
  for (const [n, ua] of Object.entries(TEST_UAS)) {
    const r = await getJson(`${S}/player_api.php?username=${e(U)}&password=${e(P)}`, ua);
    const auth = r.json && r.json.user_info ? 'auth=' + r.json.user_info.auth + ' aktiva=' + r.json.user_info.active_cons + '/' + r.json.user_info.max_connections : '';
    console.log(n.padEnd(9), 'api  ', r.error ? 'FEL ' + r.error : r.status, auth);
    if (!list && r.json && r.json.user_info) {
      const l = await getJson(`${S}/player_api.php?username=${e(U)}&password=${e(P)}&action=get_live_streams`, ua);
      if (Array.isArray(l.json)) list = l.json;
    }
    await new Promise((x) => setTimeout(x, 800));
  }
  if (!list || !list.length) { console.log('Hittade ingen kanallista.'); return; }
  // Headings like "##### SVERIGE #####" are not real channels – skip them, and try a few real ones
  const real = list.filter((c) => c && c.stream_id && !/^[\s#*=\-_|.~★•]{2,}|[#*=]{3,}/.test(String(c.name || '')) && String(c.name || '').trim().length > 1);
  const want = (process.env.ID || '').trim();
  const pick = want ? list.filter((c) => String(c.stream_id) === want) : [];
  const step = Math.max(1, Math.floor(real.length / 4));
  for (let i = Math.floor(step / 2); i < real.length && pick.length < 4; i += step) pick.push(real[i]);
  console.log('-- Kanaler (' + list.length + ' i listan, ' + (list.length - real.length) + ' ser ut som rubriker) --');
  console.log('Första i listan:', String(list[0].name || '').slice(0, 30));
  for (const c of pick) for (const [n, ua] of [['VLC', TEST_UAS.VLC], ['Samsung', TEST_UAS.Samsung]]) for (const ext of ['ts', 'm3u8']) {
    const r = await rawGet(`${S}/live/${e(U)}/${e(P)}/${c.stream_id}.${ext}`, ua);
    console.log(String(c.stream_id).padEnd(7), String(c.name || '').slice(0, 22).padEnd(22), n.padEnd(8), ext.padEnd(5), r.error ? 'FEL ' + r.error : `${r.status}${r.to ? ' → ' + r.to : ''} ${r.bytes}b`);
    await new Promise((x) => setTimeout(x, 1200));
  }
}

if (process.argv[2] === 'test') {
  uaTest().then(() => process.exit(0));
} else if (process.argv[2] === 'link') {
  pairLink().then((l) => { console.log(l || 'Tailscale är inte igång – kör: tailscale up'); process.exit(0); });
} else if (process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1])) {
  http.createServer((q, s) => handle(q, s).catch(() => { try { s.destroy(); } catch (e) {} })).listen(PORT, () => console.log('Zappio hemma ' + VERSION + ' – strömmar på port ' + PORT));
  http.createServer((q, s) => admin(q, s).catch(() => { try { s.destroy(); } catch (e) {} })).listen(ADMIN_PORT, () => console.log('Inställningssida på port ' + ADMIN_PORT + ' (bara hemma)'));
}
