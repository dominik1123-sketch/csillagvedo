import { neon } from '@neondatabase/serverless';
import { randomBytes, randomUUID, createHmac, timingSafeEqual } from 'node:crypto';

const SESSION_COOKIE = 'csillagvedo_session';
const OWNER_SESSION_COOKIE = 'csillagvedo_owner';
const OWNER_STATE_COOKIE = 'csillagvedo_owner_state';
const SESSION_MAX_AGE = 60 * 60 * 24 * 365;
const OWNER_SESSION_MAX_AGE = 60 * 60 * 3;
const OWNER_EMAIL_DEFAULT = 'olahjanosdominik1123@gmail.com';

let schemaReadyPromise = null;
let cachedDatabaseUrl = null;
let cachedSql = null;

function database() {
  const url = process.env.DATABASE_URL;
  if (!url) return null;
  if (!cachedSql || cachedDatabaseUrl !== url) {
    cachedDatabaseUrl = url;
    cachedSql = neon(url);
    schemaReadyPromise = null;
  }
  return cachedSql;
}

async function ensureSchema(sql) {
  if (!schemaReadyPromise) {
    schemaReadyPromise = sql.transaction([
      sql`CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        name_key TEXT NOT NULL UNIQUE,
        device_label TEXT NOT NULL DEFAULT 'Ismeretlen eszköz',
        best_wave INTEGER NOT NULL DEFAULT 1,
        best_score BIGINT NOT NULL DEFAULT 0,
        created_at BIGINT NOT NULL,
        updated_at BIGINT NOT NULL
      )`,
      sql`CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL
      )`,
      sql`CREATE INDEX IF NOT EXISTS idx_accounts_rank ON accounts(best_wave DESC, best_score DESC, created_at ASC)`,
      sql`CREATE INDEX IF NOT EXISTS idx_sessions_account ON sessions(account_id)`,
      sql`CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at)`
    ]).catch(err => {
      schemaReadyPromise = null;
      throw err;
    });
  }
  return schemaReadyPromise;
}

const BLOCKED_NAME_ROOTS = [
  'nigger','nigga','neger','cigany','ciganyok','gypsy','gipsy','zigeuner',
  'nazi','naci','nacis','naczi','hitler','heilhitler','swastika','siegheil','whitepower','kkk',
  'bazd','basz','fasz','geci','kurva','picsa','pina','segg','szop','kuki','kukirudi',
  'pocs','pocsom','porno','porn','szex','sex','perverz','pedofil','eroszak','megeroszakol',
  'buzi','buzis','buzik','homokos','homoszexualis','homosexual','lezbi','lezbikus','lesbi','leszbikus','lesbian','transz','transgender',
  'fuck','fucker','fucking','shit','bitch','cunt','dick','cock','pussy','whore','slut',
  'blowjob','handjob','anal','hentai','rape','rapist','incest','pedo','pedophile',
  'scheisse','scheiße','arschloch','hurensohn','fotze','fick',
  'putain','merde','salope','encule','enculé','puta','mierda','cono','coño','polla','joder',
  'cazzo','puttana','merda','stronzo','pula','pizda','muie','kurwa','chuj','pierdol','jebac','jebać',
  'blyat','bljat','suka','pidar','pizdec','orospu','siktir','amk'
];
const BLOCKED_NAME_SYMBOLS = /[卐卍࿕࿖]/u;
const RESERVED_NAME_ROOTS = [
  'admin','administrator','moderator','modteam','support','system','developer','devteam',
  'owner','staff','official','vercel','globalcommand','csillagvedo'
];

function json(status, payload, headers = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers
    }
  });
}

function cleanName(value) {
  return String(value || '')
    .normalize('NFKC')
    .replace(/[<>\u0000-\u001F\u007F]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 16);
}

function normalizeNameForModeration(value) {
  let text = String(value || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase();
  const confusableMap = {
    'а':'a','ɑ':'a','α':'a','е':'e','ε':'e','ё':'e','і':'i','ї':'i','ι':'i','ј':'j',
    'о':'o','ο':'o','р':'p','ρ':'p','с':'c','ϲ':'c','х':'x','χ':'x','у':'y','υ':'y',
    'к':'k','κ':'k','м':'m','т':'t','ν':'v','в':'b','н':'h'
  };
  text = Array.from(text, ch => confusableMap[ch] || ch).join('');
  text = text
    .replace(/[@4]/g, 'a')
    .replace(/[3]/g, 'e')
    .replace(/[1!|]/g, 'i')
    .replace(/[0]/g, 'o')
    .replace(/[5$]/g, 's')
    .replace(/[7+]/g, 't')
    .replace(/[8]/g, 'b');
  const spaced = text.replace(/[^a-z0-9]+/g, ' ').trim().replace(/\s+/g, ' ');
  return { spaced, compact: spaced.replace(/[^a-z0-9]/g, ''), tokens: spaced ? spaced.split(' ') : [] };
}

function validatePilotName(name) {
  if (BLOCKED_NAME_SYMBOLS.test(String(name || ''))) return false;
  const n = normalizeNameForModeration(name);
  if (!n.compact) return false;
  if (RESERVED_NAME_ROOTS.some(term => n.compact === term || n.compact.startsWith(term + 'team'))) return false;
  return !BLOCKED_NAME_ROOTS.some(term => {
    const t = normalizeNameForModeration(term).compact;
    if (!t) return false;
    if (t.length <= 4) {
      if (n.compact === t || n.compact.startsWith(t)) return true;
    } else if (n.compact.includes(t)) {
      return true;
    }
    return n.tokens.some(token => token === t || (t.length >= 3 && token.startsWith(t)));
  });
}

function nameKey(name) {
  return cleanName(name).normalize('NFKC').toLocaleLowerCase('hu-HU');
}

function cleanDevice(value) {
  return String(value || 'Ismeretlen eszköz')
    .replace(/[<>\u0000-\u001F\u007F]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64) || 'Ismeretlen eszköz';
}

function parseCookies(request) {
  const out = {};
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key) {
      try { out[key] = decodeURIComponent(value); }
      catch { out[key] = value; }
    }
  }
  return out;
}

function cookie(name, value, maxAge) {
  return `${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax; Secure`;
}

function clearCookie(name) {
  return `${name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure`;
}

function randomToken(bytes = 32) {
  return randomBytes(bytes).toString('base64url');
}

function hmac(secret, value) {
  return createHmac('sha256', secret).update(value).digest('base64url');
}

function makeOwnerSession(email) {
  const payload = Buffer.from(JSON.stringify({
    email: String(email).toLowerCase(),
    exp: Date.now() + OWNER_SESSION_MAX_AGE * 1000
  }), 'utf8').toString('base64url');
  const sig = hmac(process.env.OWNER_SESSION_SECRET, payload);
  return `${payload}.${sig}`;
}

function verifyOwnerSession(request) {
  if (!process.env.OWNER_SESSION_SECRET) return null;
  const token = parseCookies(request)[OWNER_SESSION_COOKIE] || '';
  const [payload, sig] = token.split('.');
  if (!payload || !sig) return null;
  const expected = hmac(process.env.OWNER_SESSION_SECRET, payload);
  const sigBuf = Buffer.from(sig);
  const expectedBuf = Buffer.from(expected);
  if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) return null;
  let data;
  try { data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')); }
  catch { return null; }
  if (!data?.email || !data?.exp || Date.now() > Number(data.exp)) return null;
  const expectedEmail = String(process.env.OWNER_EMAIL || OWNER_EMAIL_DEFAULT).trim().toLowerCase();
  if (String(data.email).toLowerCase() !== expectedEmail) return null;
  return { email: expectedEmail, verified: true };
}

function publicAccount(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    deviceLabel: row.device_label,
    bestWave: Number(row.best_wave) || 1,
    bestScore: Number(row.best_score) || 0,
    createdAt: Number(row.created_at) || 0,
    updatedAt: Number(row.updated_at) || 0
  };
}

async function getLeaderboard(sql, limit = 20) {
  const rows = await sql`
    SELECT id, name, device_label, best_wave, best_score, created_at, updated_at
    FROM accounts
    ORDER BY best_wave DESC, best_score DESC, created_at ASC
    LIMIT ${limit}
  `;
  return rows.map(publicAccount);
}

async function getAllPlayers(sql) {
  const rows = await sql`
    SELECT id, name, device_label, best_wave, best_score, created_at, updated_at
    FROM accounts
    ORDER BY best_wave DESC, best_score DESC, created_at ASC
  `;
  return rows.map(publicAccount);
}

async function accountFromSession(request, sql) {
  const token = parseCookies(request)[SESSION_COOKIE] || '';
  if (!token) return null;
  const now = Date.now();
  const rows = await sql`
    SELECT a.id, a.name, a.device_label, a.best_wave, a.best_score, a.created_at, a.updated_at
    FROM sessions s
    JOIN accounts a ON a.id = s.account_id
    WHERE s.token = ${token} AND s.expires_at > ${now}
    LIMIT 1
  `;
  return publicAccount(rows[0]);
}

async function bodyJson(request) {
  const text = await request.text();
  if (text.length > 16384) throw Object.assign(new Error('BODY_TOO_LARGE'), { status: 413 });
  try { return text ? JSON.parse(text) : {}; }
  catch { throw Object.assign(new Error('INVALID_JSON'), { status: 400 }); }
}

function requireSameOrigin(request) {
  const url = new URL(request.url);
  const origin = request.headers.get('origin');
  if (origin && origin !== url.origin) throw Object.assign(new Error('BAD_ORIGIN'), { status: 403 });
}

function ownerConfigReady() {
  return Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET && process.env.OWNER_SESSION_SECRET);
}

function publicOrigin(url) {
  if (process.env.PUBLIC_ORIGIN) return String(process.env.PUBLIC_ORIGIN).replace(/\/$/, '');
  if (process.env.VERCEL_PROJECT_PRODUCTION_URL) return `https://${process.env.VERCEL_PROJECT_PRODUCTION_URL}`;
  return url.origin;
}

function ownerSiteInfo(request) {
  const url = new URL(request.url);
  return {
    id: process.env.VERCEL_PROJECT_ID || url.host,
    name: process.env.PROJECT_NAME || process.env.VERCEL_PROJECT_PRODUCTION_URL || url.hostname,
    url: publicOrigin(url),
    platform: 'Vercel Functions + Neon Postgres'
  };
}

function resolveRoute(request) {
  const url = new URL(request.url);
  const queryRoute = url.searchParams.get('route');
  if (queryRoute) return '/' + queryRoute.replace(/^\/+/, '');
  const direct = url.pathname.replace(/^\/api\/router\/?/, '');
  return direct ? '/' + direct.replace(/^\/+/, '') : '/';
}

async function handle(request, forcedRoute = null) {
  const sql = database();
  if (!sql) return json(503, { error: 'A Neon adatbázis nincs bekötve. Telepítsd a Neon integrációt vagy add meg a DATABASE_URL változót.' });
  await ensureSchema(sql);

  const url = new URL(request.url);
  const route = forcedRoute || resolveRoute(request);

  if (request.method === 'GET' && route === '/health') {
    const rows = await sql`SELECT COUNT(*)::bigint AS count FROM accounts`;
    return json(200, { ok: true, service: 'csillagvedo-vercel-command', accounts: Number(rows[0]?.count) || 0 });
  }

  if (request.method === 'GET' && route === '/leaderboard') {
    return json(200, { leaderboard: await getLeaderboard(sql) });
  }

  if (request.method === 'GET' && route === '/me') {
    const account = await accountFromSession(request, sql);
    if (!account) return json(401, { error: 'Nincs aktív online account.' });
    return json(200, { account });
  }

  if (request.method === 'POST' && route === '/register') {
    requireSameOrigin(request);
    const existing = await accountFromSession(request, sql);
    if (existing) return json(200, { account: existing, locked: true });

    const body = await bodyJson(request);
    const name = cleanName(body.name);
    const deviceLabel = cleanDevice(body.deviceLabel);
    if (name.length < 2) return json(400, { error: 'A pilótanév legalább 2 karakter legyen.' });
    if (!validatePilotName(name)) return json(400, { error: 'Ez a pilótanév nem engedélyezett. Válassz semleges, nem sértő nevet.' });

    const key = nameKey(name);
    const taken = await sql`SELECT id FROM accounts WHERE name_key = ${key} LIMIT 1`;
    if (taken.length) return json(409, { error: 'Ez a pilótanév már foglalt a globális rendszerben.' });

    const id = randomUUID();
    const token = randomToken(32);
    const now = Date.now();
    const expires = now + SESSION_MAX_AGE * 1000;
    try {
      await sql.transaction([
        sql`INSERT INTO accounts (id, name, name_key, device_label, best_wave, best_score, created_at, updated_at)
            VALUES (${id}, ${name}, ${key}, ${deviceLabel}, 1, 0, ${now}, ${now})`,
        sql`INSERT INTO sessions (token, account_id, created_at, expires_at)
            VALUES (${token}, ${id}, ${now}, ${expires})`
      ]);
    } catch (err) {
      if (err?.code === '23505' || String(err?.message || '').toLowerCase().includes('unique')) {
        return json(409, { error: 'Ez a pilótanév már foglalt a globális rendszerben.' });
      }
      throw err;
    }
    const account = { id, name, deviceLabel, bestWave: 1, bestScore: 0, createdAt: now, updatedAt: now };
    return json(201, { account }, { 'set-cookie': cookie(SESSION_COOKIE, token, SESSION_MAX_AGE) });
  }


  if (request.method === 'POST' && route === '/rename') {
    requireSameOrigin(request);
    const token = parseCookies(request)[SESSION_COOKIE] || '';
    if (!token) return json(401, { error: 'Bejelentkezés szükséges.' });
    const now = Date.now();
    const sessions = await sql`SELECT account_id FROM sessions WHERE token = ${token} AND expires_at > ${now} LIMIT 1`;
    const accountId = sessions[0]?.account_id;
    if (!accountId) return json(401, { error: 'Bejelentkezés szükséges.' });

    const body = await bodyJson(request);
    const name = cleanName(body.name);
    if (name.length < 2) return json(400, { error: 'A pilótanév legalább 2 karakter legyen.' });
    if (!validatePilotName(name)) return json(400, { error: 'Ez a pilótanév nem engedélyezett. Válassz semleges, nem sértő nevet.' });

    const key = nameKey(name);
    const conflict = await sql`SELECT id FROM accounts WHERE name_key = ${key} AND id <> ${accountId} LIMIT 1`;
    if (conflict.length) return json(409, { error: 'Ez a pilótanév már foglalt a globális rendszerben.' });

    await sql`
      UPDATE accounts
      SET name = ${name}, name_key = ${key}, updated_at = ${now}
      WHERE id = ${accountId}
    `;
    const rows = await sql`SELECT id, name, device_label, best_wave, best_score, created_at, updated_at FROM accounts WHERE id = ${accountId} LIMIT 1`;
    return json(200, { account: publicAccount(rows[0]), leaderboard: await getLeaderboard(sql) });
  }

  if (request.method === 'POST' && route === '/progress') {
    requireSameOrigin(request);
    const token = parseCookies(request)[SESSION_COOKIE] || '';
    if (!token) return json(401, { error: 'Bejelentkezés szükséges.' });
    const now = Date.now();
    const sessions = await sql`SELECT account_id FROM sessions WHERE token = ${token} AND expires_at > ${now} LIMIT 1`;
    const accountId = sessions[0]?.account_id;
    if (!accountId) return json(401, { error: 'Bejelentkezés szükséges.' });

    const body = await bodyJson(request);
    const wave = Math.max(1, Math.min(9999, Math.floor(Number(body.wave) || 1)));
    const score = Math.max(0, Math.min(2_000_000_000, Math.floor(Number(body.score) || 0)));
    await sql`
      UPDATE accounts
      SET best_wave = GREATEST(best_wave, ${wave}),
          best_score = GREATEST(best_score, ${score}),
          updated_at = ${now}
      WHERE id = ${accountId}
    `;
    const rows = await sql`SELECT id, name, device_label, best_wave, best_score, created_at, updated_at FROM accounts WHERE id = ${accountId} LIMIT 1`;
    return json(200, { account: publicAccount(rows[0]), leaderboard: await getLeaderboard(sql) });
  }

  // ---------------- OWNER GOOGLE OAUTH ----------------
  if (request.method === 'GET' && route === '/owner/login') {
    if (!ownerConfigReady()) return json(503, { error: 'Az OWNER Google OAuth nincs beállítva a Vercel Environment Variables részben.' });
    const state = randomToken(24);
    const origin = publicOrigin(url);
    const redirectUri = `${origin}/api/owner/callback`;
    const auth = new URL('https://accounts.google.com/o/oauth2/v2/auth');
    auth.searchParams.set('client_id', process.env.GOOGLE_CLIENT_ID);
    auth.searchParams.set('redirect_uri', redirectUri);
    auth.searchParams.set('response_type', 'code');
    auth.searchParams.set('scope', 'openid email');
    auth.searchParams.set('state', state);
    auth.searchParams.set('prompt', 'select_account');
    auth.searchParams.set('include_granted_scopes', 'true');
    return new Response(null, {
      status: 302,
      headers: {
        location: auth.toString(),
        'set-cookie': cookie(OWNER_STATE_COOKIE, state, 600)
      }
    });
  }

  if (request.method === 'GET' && route === '/owner/callback') {
    if (!ownerConfigReady()) return json(503, { error: 'Az OWNER Google OAuth nincs beállítva.' });
    const state = url.searchParams.get('state') || '';
    const code = url.searchParams.get('code') || '';
    const storedState = parseCookies(request)[OWNER_STATE_COOKIE] || '';
    if (!state || !code || !storedState || state !== storedState) {
      return json(400, { error: 'Érvénytelen OWNER OAuth state.' }, { 'set-cookie': clearCookie(OWNER_STATE_COOKIE) });
    }
    const origin = publicOrigin(url);
    const redirectUri = `${origin}/api/owner/callback`;
    const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.GOOGLE_CLIENT_ID,
        client_secret: process.env.GOOGLE_CLIENT_SECRET,
        code,
        grant_type: 'authorization_code',
        redirect_uri: redirectUri
      })
    });
    const tokens = await tokenRes.json();
    if (!tokenRes.ok || !tokens.access_token) return json(401, { error: 'Google token exchange sikertelen.' });

    const infoRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
      headers: { authorization: `Bearer ${tokens.access_token}` }
    });
    const info = await infoRes.json();
    const expectedEmail = String(process.env.OWNER_EMAIL || OWNER_EMAIL_DEFAULT).trim().toLowerCase();
    const actualEmail = String(info.email || '').trim().toLowerCase();
    if (!infoRes.ok || info.email_verified !== true || actualEmail !== expectedEmail) {
      return json(403, { error: 'Ez a Google-fiók nem rendelkezik OWNER jogosultsággal.' }, { 'set-cookie': clearCookie(OWNER_STATE_COOKIE) });
    }

    const ownerSession = makeOwnerSession(actualEmail);
    const headers = new Headers({ location: '/?owner_login=1' });
    headers.append('set-cookie', cookie(OWNER_SESSION_COOKIE, ownerSession, OWNER_SESSION_MAX_AGE));
    headers.append('set-cookie', clearCookie(OWNER_STATE_COOKIE));
    return new Response(null, { status: 302, headers });
  }

  if (request.method === 'POST' && route === '/owner/logout') {
    requireSameOrigin(request);
    return json(200, { ok: true }, { 'set-cookie': clearCookie(OWNER_SESSION_COOKIE) });
  }

  if (request.method === 'GET' && route === '/owner/status') {
    const owner = verifyOwnerSession(request);
    if (!owner) return json(401, { error: 'OWNER Google-hitelesítés szükséges.' });
    return json(200, { owner, site: ownerSiteInfo(request) });
  }

  if (request.method === 'GET' && route === '/owner/players') {
    const owner = verifyOwnerSession(request);
    if (!owner) return json(401, { error: 'OWNER Google-hitelesítés szükséges.' });
    return json(200, {
      owner,
      site: ownerSiteInfo(request),
      players: await getAllPlayers(sql),
      leaderboard: await getLeaderboard(sql)
    });
  }

  if (request.method === 'POST' && route === '/owner/player/update') {
    requireSameOrigin(request);
    const owner = verifyOwnerSession(request);
    if (!owner) return json(401, { error: 'OWNER Google-hitelesítés szükséges.' });
    const body = await bodyJson(request);
    const id = String(body.id || '').trim();
    const name = cleanName(body.name);
    const bestWave = Math.max(1, Math.min(9999, Math.floor(Number(body.bestWave) || 1)));
    const bestScore = Math.max(0, Math.min(2_000_000_000, Math.floor(Number(body.bestScore) || 0)));
    if (!id) return json(400, { error: 'Hiányzó játékos ID.' });
    if (name.length < 2 || !validatePilotName(name)) return json(400, { error: 'Érvénytelen vagy tiltott pilótanév.' });
    const account = await sql`SELECT id FROM accounts WHERE id = ${id} LIMIT 1`;
    if (!account.length) return json(404, { error: 'A játékos nem található.' });
    const key = nameKey(name);
    const conflict = await sql`SELECT id FROM accounts WHERE name_key = ${key} AND id <> ${id} LIMIT 1`;
    if (conflict.length) return json(409, { error: 'Ez a pilótanév már foglalt.' });
    await sql`
      UPDATE accounts
      SET name = ${name}, name_key = ${key}, best_wave = ${bestWave}, best_score = ${bestScore}, updated_at = ${Date.now()}
      WHERE id = ${id}
    `;
    console.log('OWNER_UPDATE', { owner: owner.email, playerId: id, bestWave, bestScore });
    return json(200, { ok: true, players: await getAllPlayers(sql), leaderboard: await getLeaderboard(sql) });
  }

  if (request.method === 'POST' && route === '/owner/player/delete') {
    requireSameOrigin(request);
    const owner = verifyOwnerSession(request);
    if (!owner) return json(401, { error: 'OWNER Google-hitelesítés szükséges.' });
    const body = await bodyJson(request);
    const id = String(body.id || '').trim();
    if (!id) return json(400, { error: 'Hiányzó játékos ID.' });
    const account = await sql`SELECT id FROM accounts WHERE id = ${id} LIMIT 1`;
    if (!account.length) return json(404, { error: 'A játékos nem található.' });
    await sql.transaction([
      sql`DELETE FROM sessions WHERE account_id = ${id}`,
      sql`DELETE FROM accounts WHERE id = ${id}`
    ]);
    console.log('OWNER_DELETE', { owner: owner.email, playerId: id });
    return json(200, { ok: true, players: await getAllPlayers(sql), leaderboard: await getLeaderboard(sql) });
  }

  return json(404, { error: 'Ismeretlen API végpont.' });
}

export async function handleRoute(request, forcedRoute = null) {
  try {
    return await handle(request, forcedRoute);
  } catch (err) {
    console.error(err);
    const status = Number(err?.status) || 500;
    if (status === 400) return json(400, { error: 'Hibás kérés.' });
    if (status === 403) return json(403, { error: 'A kérés eredete nem engedélyezett.' });
    if (status === 413) return json(413, { error: 'Túl nagy kérés.' });
    return json(500, { error: 'Vercel szerverhiba.' });
  }
}

export default {
  fetch(request) {
    return handleRoute(request);
  }
};
