// Accounts + progress sync for the exam apps (Cloudflare Worker + D1).
//
// Flow: sign up with an email address (the user ID, not verified) -> one sync code (UUID)
// shown once. Email + sync code open the progress on any device. Lost code = progress gone;
// only a SHA-256 hash of the code is stored.
// Multi-tenant: every request names an app id (a row in the apps table), and progress
// is stored per (user, app), so one account can hold progress for several exam products.
// Abuse controls: Turnstile on sign-up, per-IP and global rate limits, throwaway-domain
// block list, and a daily clean-up that frees emails of accounts that never saved progress.
//
// Bindings / settings (see wrangler.toml):
//   DB                D1 database
//   ALLOWED_ORIGINS   comma-separated web origins allowed to call the API
//   DAILY_SIGNUP_CAP  optional global cap on sign-ups per day (default 2000)
// Secret (wrangler secret put): TURNSTILE_SECRET

const MAX_DATA = 512 * 1024;
const HOUR = 3600 * 1000, DAY = 24 * HOUR;
const EMAIL_RE = /^[^\s@]{1,64}@[a-z0-9-]+(\.[a-z0-9-]+)+$/;
const APP_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

// Common throwaway-mail domains. Extend as abuse shows up.
const DISPOSABLE = new Set(`10minutemail.com 10minutemail.net 20minutemail.com 33mail.com anonaddy.me burnermail.io
discard.email dispostable.com dropmail.me emailondeck.com fakeinbox.com fakemail.net getairmail.com getnada.com
guerrillamail.biz guerrillamail.com guerrillamail.de guerrillamail.info guerrillamail.net guerrillamail.org
guerrillamailblock.com harakirimail.com inboxbear.com incognitomail.org mailcatch.com maildrop.cc mailinator.com
mailinator.net mailnesia.com mailpoof.com mailsac.com mintemail.com moakt.com mohmal.com mytemp.email nada.email
sharklasers.com spam4.me spamgourmet.com temp-mail.io temp-mail.org tempail.com tempmail.dev tempmail.net
tempmailo.com tempr.email throwawaymail.com trashmail.com trashmail.de trashmail.net yopmail.com yopmail.fr
yopmail.net emailfake.com fakemailgenerator.com mail.tm mailto.plus tmpmail.org tmpmail.net`.split(/\s+/));

/* ---------- helpers ---------- */
function cors(req, env) {
  const origin = req.headers.get('Origin') || '';
  const allowed = (env.ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const ok = allowed.includes(origin) || (env.ALLOW_LOCALHOST === '1' && /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin));
  return {
    'Access-Control-Allow-Origin': ok ? origin : (allowed[0] || ''),
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}
const json = (obj, status, h) => new Response(JSON.stringify(obj), { status, headers: { ...h, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
async function sha(s) {
  const b = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
}
function same(a, b) { if (a.length !== b.length) return false; let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0; }
class HttpError extends Error { constructor(status, code, extra) { super(code); this.status = status; this.code = code; this.extra = extra || {}; } }
const fail = (status, code, extra) => { throw new HttpError(status, code, extra); };

// Fixed-window counter in D1. Returns false once `limit` is passed in the window.
async function allow(env, purpose, subject, limit, windowMs) {
  const now = Date.now(), win = Math.floor(now / windowMs);
  const k = `${purpose}:${subject}:${win}`;
  const row = await env.DB.prepare('INSERT INTO rate (k, n, expires_at) VALUES (?1, 1, ?2) ON CONFLICT(k) DO UPDATE SET n = n + 1 RETURNING n')
    .bind(k, (win + 1) * windowMs).first();
  if (Math.random() < 0.02) await env.DB.prepare('DELETE FROM rate WHERE expires_at < ?1').bind(now).run();
  return row.n <= limit;
}

async function checkTurnstile(env, token, ip) {
  if (!env.TURNSTILE_SECRET) fail(500, 'server_not_configured');
  if (!token || typeof token !== 'string' || token.length > 2048) fail(403, 'bot_check_failed');
  const fd = new FormData();
  fd.append('secret', env.TURNSTILE_SECRET); fd.append('response', token);
  if (ip) fd.append('remoteip', ip);
  const r = await (env.TURNSTILE_FETCH || fetch)('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: fd });
  const j = await r.json().catch(() => ({}));
  if (!j.success) fail(403, 'bot_check_failed');
}

async function getApp(env, id) {
  if (!APP_RE.test(String(id || ''))) fail(400, 'bad_app');
  const a = await env.DB.prepare('SELECT id, name FROM apps WHERE id = ?1 AND active = 1').bind(id).first();
  if (!a) fail(400, 'bad_app');
  return a;
}
function normEmail(e) {
  const s = String(e || '').trim().toLowerCase();
  if (s.length > 254 || !EMAIL_RE.test(s)) fail(400, 'bad_email');
  return s;
}
async function userByLogin(env, b, ip) {
  const email = normEmail(b.email);
  const c = String(b.code || '').trim().toLowerCase();
  if (!UUID_RE.test(c)) fail(403, 'bad_login');
  const row = await env.DB.prepare('SELECT u.id FROM sync_codes s JOIN users u ON u.id = s.user_id WHERE s.code_hash = ?1 AND u.email = ?2')
    .bind(await sha(c), email).first();
  if (!row) {
    if (!(await allow(env, 'badlogin-ip', ip, 30, HOUR))) fail(429, 'rate_limited');
    fail(403, 'bad_login');
  }
  return row.id;
}
async function wipeUser(env, uid) {
  await env.DB.batch([
    env.DB.prepare('DELETE FROM progress WHERE user_id = ?1').bind(uid),
    env.DB.prepare('DELETE FROM sync_codes WHERE user_id = ?1').bind(uid),
    env.DB.prepare('DELETE FROM users WHERE id = ?1').bind(uid),
  ]);
}

/* ---------- routes ---------- */
async function signup(env, b, ip) {
  const app = await getApp(env, b.app);
  const email = normEmail(b.email);
  if (DISPOSABLE.has(email.split('@')[1])) fail(400, 'disposable_email');
  if (b.consent !== true) fail(400, 'consent_required');
  if (!(await allow(env, 'signup-ip', ip, 20, HOUR))) fail(429, 'rate_limited');
  await checkTurnstile(env, b.turnstile, ip);
  if (!(await allow(env, 'signup-all', 'day', Number(env.DAILY_SIGNUP_CAP || 2000), DAY))) fail(429, 'busy');
  const uid = crypto.randomUUID(), sync = crypto.randomUUID(), now = Date.now();
  try {
    await env.DB.batch([
      env.DB.prepare('INSERT INTO users (id, email, signup_app, consent_at, created_at, last_seen) VALUES (?1, ?2, ?3, ?4, ?4, ?4)').bind(uid, email, app.id, now),
      env.DB.prepare('INSERT INTO sync_codes (code_hash, user_id, created_at) VALUES (?1, ?2, ?3)').bind(await sha(sync), uid, now),
    ]);
  } catch (e) {
    if (/UNIQUE/i.test(String(e && e.message || e))) fail(409, 'account_exists');
    throw e;
  }
  return { ok: true, sync_code: sync };
}

async function syncLoad(env, b, ip) {
  const app = await getApp(env, b.app);
  if (!(await allow(env, 'sync-ip', ip, 600, HOUR))) fail(429, 'rate_limited');
  const uid = await userByLogin(env, b, ip);
  const row = await env.DB.prepare('SELECT data, upd FROM progress WHERE user_id = ?1 AND app_id = ?2').bind(uid, app.id).first();
  await env.DB.prepare('UPDATE users SET last_seen = ?1 WHERE id = ?2').bind(Date.now(), uid).run();
  return { ok: true, data: row ? row.data : null, upd: row ? row.upd : 0 };
}

async function syncSave(env, b, ip) {
  const app = await getApp(env, b.app);
  if (!(await allow(env, 'sync-ip', ip, 600, HOUR))) fail(429, 'rate_limited');
  const uid = await userByLogin(env, b, ip);
  const data = typeof b.data === 'string' ? b.data : '';
  if (!data || data.length > MAX_DATA) fail(400, 'bad_data');
  const upd = Date.now();
  await env.DB.batch([
    env.DB.prepare(`INSERT INTO progress (user_id, app_id, data, upd) VALUES (?1, ?2, ?3, ?4)
      ON CONFLICT(user_id, app_id) DO UPDATE SET data = ?3, upd = ?4`).bind(uid, app.id, data, upd),
    env.DB.prepare('UPDATE users SET last_seen = ?1 WHERE id = ?2').bind(upd, uid),
  ]);
  return { ok: true, upd };
}

async function accountDelete(env, b, ip) {
  if (!(await allow(env, 'sync-ip', ip, 600, HOUR))) fail(429, 'rate_limited');
  const uid = await userByLogin(env, b, ip);
  await wipeUser(env, uid);
  return { ok: true, deleted: true };
}

const ROUTES = { '/signup': signup, '/sync/load': syncLoad, '/sync/save': syncSave, '/account/delete': accountDelete };

// Daily clean-up (cron): free emails of accounts that never saved progress within 7 days,
// and remove accounts unused for 2 years.
async function cleanup(env) {
  const now = Date.now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM sync_codes WHERE user_id IN (SELECT id FROM users u WHERE u.created_at < ?1 AND NOT EXISTS (SELECT 1 FROM progress p WHERE p.user_id = u.id))').bind(now - 7 * DAY),
    env.DB.prepare('DELETE FROM users WHERE created_at < ?1 AND NOT EXISTS (SELECT 1 FROM progress p WHERE p.user_id = users.id)').bind(now - 7 * DAY),
    env.DB.prepare('DELETE FROM progress WHERE user_id IN (SELECT id FROM users WHERE last_seen < ?1)').bind(now - 730 * DAY),
    env.DB.prepare('DELETE FROM sync_codes WHERE user_id IN (SELECT id FROM users WHERE last_seen < ?1)').bind(now - 730 * DAY),
    env.DB.prepare('DELETE FROM users WHERE last_seen < ?1').bind(now - 730 * DAY),
    env.DB.prepare('DELETE FROM rate WHERE expires_at < ?1').bind(now),
  ]);
}

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(cleanup(env)); },
  async fetch(req, env) {
    const h = cors(req, env);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: h });
    const path = new URL(req.url).pathname;
    if (req.method !== 'POST') return json({ ok: true, service: 'exam-sync' }, 200, h);
    const route = ROUTES[path];
    if (!route) return json({ error: 'no_route' }, 404, h);
    if (Number(req.headers.get('Content-Length') || 0) > MAX_DATA + 8192) return json({ error: 'too_large' }, 413, h);
    let body;
    try { body = JSON.parse(await req.text()); if (!body || typeof body !== 'object') throw 0; } catch (e) { return json({ error: 'bad_json' }, 400, h); }
    const ip = req.headers.get('CF-Connecting-IP') || 'unknown';
    try { return json(await route(env, body, ip), 200, h); }
    catch (e) {
      if (e instanceof HttpError) return json({ error: e.code, ...e.extra }, e.status, h);
      console.log('error', path, String(e && e.stack || e));
      return json({ error: 'server_error' }, 500, h);
    }
  },
};
