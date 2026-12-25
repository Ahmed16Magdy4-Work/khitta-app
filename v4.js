/* khitta-api v4 - accounts, sessions and file access for the Khitta page.
   Deploy as a separate worker; it binds the SAME KV namespace as khitta-store
   (binding name FILES) and keeps the existing key layout:
     in/<uploadId>/<name>, out/<uploadId>/<name>, fixed/<uploadId>/<name>
   New keys:
     auth/user/<username>   { name, role, salt, hash, iterations, created }
     auth/session/<token>   { u, exp }
     owner/<uploadId>       username
*/

const ALLOW_ORIGIN = 'https://ahmed16magdy4-work.github.io';
const ITERATIONS = 100000;
const SESSION_DAYS = 7;
const REMEMBER_DAYS = 30;
const MAX_FAILS = 5;
const FAIL_WINDOW = 15 * 60;

const enc = new TextEncoder();

function cors() {
  return {
    'Access-Control-Allow-Origin': ALLOW_ORIGIN,
    'Access-Control-Allow-Headers': 'content-type,authorization,x-key',
    'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
    'Access-Control-Max-Age': '86400'
  };
}
function json(body, status) {
  return new Response(JSON.stringify(body), {
    status: status || 200,
    headers: Object.assign({ 'content-type': 'application/json; charset=utf-8' }, cors())
  });
}
function bin(data, type) {
  return new Response(data, { headers: Object.assign({ 'content-type': type || 'application/octet-stream' }, cors()) });
}
function b64(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
  return btoa(out);
}
function unb64(text) {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}
function randomHex(bytes) {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return Array.from(b).map(x => x.toString(16).padStart(2, '0')).join('');
}
async function hashPassword(password, saltB64, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: unb64(saltB64), iterations: iterations || ITERATIONS, hash: 'SHA-256' },
    key, 256
  );
  return b64(new Uint8Array(bits));
}
const RANK = { owner: 3, operator: 2, user: 1 };
function can(role, minimum) { return (RANK[role] || 0) >= (RANK[minimum] || 99); }

function bearer(req) {
  const header = req.headers.get('authorization') || '';
  return header.indexOf('Bearer ') === 0 ? header.slice(7).trim() : '';
}

async function session(env, req) {
  const token = bearer(req);
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const raw = await env.FILES.get('auth/session/' + token);
  if (!raw) return null;
  let data = null;
  try { data = JSON.parse(raw); } catch (e) { return null; }
  if (!data || !data.u || !data.exp || data.exp < Date.now()) return null;
  const user = await env.FILES.get('auth/user/' + data.u);
  if (!user) return null;
  let record = null;
  try { record = JSON.parse(user); } catch (e) { return null; }
  return { token: token, username: data.u, role: record.role, name: record.name || data.u };
}

async function ownerOf(env, id) {
  const raw = await env.FILES.get('owner/' + id);
  return raw ? raw.trim() : '';
}

async function mayRead(env, user, id) {
  if (can(user.role, 'operator')) return true;
  const owner = await ownerOf(env, id);
  if (!owner) return true; /* legacy uploads belong to the owner account */
  return owner === user.username;
}

function newToken() { return randomHex(32); }

async function putSession(env, username, remember) {
  const token = newToken();
  const days = remember ? REMEMBER_DAYS : SESSION_DAYS;
  const exp = Date.now() + days * 24 * 60 * 60 * 1000;
  await env.FILES.put('auth/session/' + token, JSON.stringify({ u: username, exp: exp }), { expirationTtl: days * 24 * 60 * 60 });
  return { token: token, exp: exp };
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const path = url.pathname;

    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors() });

    /* ---------------- auth ---------------- */
    if (path === '/auth/setup' && req.method === 'POST') {
      const list = await env.FILES.list({ prefix: 'auth/user/', limit: 1 });
      if (list.keys.length) return json({ ok: false, error: 'already set up' }, 409);
      let body = null;
      try { body = await req.json(); } catch (e) { return json({ ok: false, error: 'json' }, 400); }
      const username = String(body.username || '').trim().toLowerCase();
      const password = String(body.password || '');
      if (!/^[a-z0-9._-]{3,24}$/.test(username)) return json({ ok: false, error: 'username' }, 400);
      if (password.length < 8) return json({ ok: false, error: 'short password' }, 400);
      const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
      const record = {
        name: String(body.name || username), role: 'owner', salt: salt,
        hash: await hashPassword(password, salt), iterations: ITERATIONS, created: Date.now()
      };
      await env.FILES.put('auth/user/' + username, JSON.stringify(record));
      const sessionInfo = await putSession(env, username, true);
      return json({ ok: true, token: sessionInfo.token, exp: sessionInfo.exp, user: { username: username, name: record.name, role: 'owner' } });
    }

    if (path === '/auth/login' && req.method === 'POST') {
      let body = null;
      try { body = await req.json(); } catch (e) { return json({ ok: false, error: 'json' }, 400); }
      const username = String(body.username || '').trim().toLowerCase();
      const password = String(body.password || '');
      const failKey = 'auth/fail/' + username;
      const failRaw = await env.FILES.get(failKey);
      const fail = failRaw ? JSON.parse(failRaw) : { n: 0, at: 0 };
      if (Date.now() - fail.at < FAIL_WINDOW * 1000 && fail.n >= MAX_FAILS) {
        return json({ ok: false, error: 'too many attempts' }, 429);
      }
      const raw = await env.FILES.get('auth/user/' + username);
      if (!raw) return json({ ok: false, error: 'bad credentials' }, 401);
      const record = JSON.parse(raw);
      const hash = await hashPassword(password, record.salt, record.iterations);
      if (hash !== record.hash) {
        const next = Date.now() - fail.at < FAIL_WINDOW * 1000 ? { n: fail.n + 1, at: fail.at } : { n: 1, at: Date.now() };
        await env.FILES.put(failKey, JSON.stringify(next), { expirationTtl: FAIL_WINDOW });
        return json({ ok: false, error: 'bad credentials' }, 401);
      }
      await env.FILES.delete(failKey);
      const sessionInfo = await putSession(env, username, !!body.remember);
      return json({ ok: true, token: sessionInfo.token, exp: sessionInfo.exp, user: { username: username, name: record.name, role: record.role } });
    }

    if (path === '/auth/me') {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      return json({ ok: true, user: { username: user.username, name: user.name, role: user.role } });
    }

    if (path === '/auth/logout' && req.method === 'POST') {
      const token = bearer(req);
      if (token) await env.FILES.delete('auth/session/' + token);
      return json({ ok: true });
    }

    if (path === '/auth/users') {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      if (!can(user.role, 'owner')) return json({ ok: false, error: 'owner only' }, 403);
      if (req.method === 'GET') {
        const list = await env.FILES.list({ prefix: 'auth/user/', limit: 1000 });
        const users = [];
        for (const key of list.keys) {
          const raw = await env.FILES.get(key.name);
          if (!raw) continue;
          const record = JSON.parse(raw);
          users.push({ username: key.name.replace('auth/user/', ''), name: record.name, role: record.role, created: record.created });
        }
        return json({ ok: true, users: users });
      }
      if (req.method === 'POST') {
        let body = null;
        try { body = await req.json(); } catch (e) { return json({ ok: false, error: 'json' }, 400); }
        const username = String(body.username || '').trim().toLowerCase();
        const password = String(body.password || '');
        const role = RANK[body.role] ? body.role : 'user';
        if (!/^[a-z0-9._-]{3,24}$/.test(username)) return json({ ok: false, error: 'username' }, 400);
        if (password.length < 8) return json({ ok: false, error: 'short password' }, 400);
        const exists = await env.FILES.get('auth/user/' + username);
        if (exists) return json({ ok: false, error: 'exists' }, 409);
        const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
        await env.FILES.put('auth/user/' + username, JSON.stringify({
          name: String(body.name || username), role: role, salt: salt,
          hash: await hashPassword(password, salt), iterations: ITERATIONS, created: Date.now()
        }));
        return json({ ok: true });
      }
      if (req.method === 'DELETE') {
        const username = String(url.searchParams.get('u') || '').trim().toLowerCase();
        if (!username) return json({ ok: false, error: 'u' }, 400);
        if (username === user.username) return json({ ok: false, error: 'cannot delete yourself' }, 400);
        await env.FILES.delete('auth/user/' + username);
        return json({ ok: true });
      }
    }

    /* ---------------- files ---------------- */
    if (path === '/upload' && (req.method === 'POST' || req.method === 'PUT')) {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      const raw = (url.searchParams.get('name') || 'file').replace(/\\/g, '/').replace(/\.\.+/g, '.');
      const base = raw.split('/').pop() || 'file';
      const stage = (url.searchParams.get('stage') === 'out' || raw.indexOf('out/') === 0) ? 'out' : 'in';
      let id = (url.searchParams.get('id') || '').trim();
      if (!/^[a-z0-9]{6,20}$/.test(id)) id = randomHex(6);
      if (stage === 'out') {
        const parent = await env.FILES.list({ prefix: 'in/' + id + '/', limit: 1 });
        if (!parent.keys.length) return json({ ok: false, error: 'no matching in/ upload' }, 409);
        if (!(await mayRead(env, user, id))) return json({ ok: false, error: 'not your upload' }, 403);
      }
      const body = await req.arrayBuffer();
      if (!body || !body.byteLength) return json({ ok: false, error: 'empty' }, 400);
      if (body.byteLength > 25000000) return json({ ok: false, error: 'too big' }, 413);
      const at = new Date().toISOString();
      const key = stage + '/' + id + '/' + base;
      await env.FILES.put(key, body, { metadata: { size: body.byteLength, at: at, original: base, owner: user.username } });
      if (stage === 'in') {
        const existing = await ownerOf(env, id);
        if (!existing) await env.FILES.put('owner/' + id, user.username);
      }
      return json({ ok: true, id: id, name: key, original: base, size: body.byteLength, at: at });
    }

    if (path === '/s') {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      const name = url.searchParams.get('name') || '';
      const match = /^fixed\/([a-z0-9]{6,20})\//.exec(name);
      if (!match) return json({ ok: false, error: 'name' }, 400);
      if (!(await mayRead(env, user, match[1]))) return json({ ok: false, error: 'forbidden' }, 403);
      const head = await env.FILES.get(name, { type: 'arrayBuffer' });
      if (!head) return json({ ok: true, ready: false, name: name });
      return json({ ok: true, ready: true, name: name, size: head.byteLength });
    }

    if (path === '/r') {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      const name = url.searchParams.get('name') || '';
      const match = /^(?:fixed|out)\/([a-z0-9]{6,20})\//.exec(name);
      if (!match) return json({ ok: false, error: 'name' }, 400);
      if (!(await mayRead(env, user, match[1]))) return json({ ok: false, error: 'forbidden' }, 403);
      const data = await env.FILES.get(name, { type: 'arrayBuffer' });
      if (!data) return new Response('missing', { status: 404, headers: cors() });
      return bin(data);
    }

    if (path === '/list') {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      const prefix = url.searchParams.get('prefix') || '';
      const out = [];
      let cursor = undefined;
      for (let i = 0; i < 10; i++) {
        const page = await env.FILES.list({ prefix: prefix, cursor: cursor, limit: 1000 });
        for (const key of page.keys) out.push({ name: key.name, size: (key.metadata && key.metadata.size) || 0, at: (key.metadata && key.metadata.at) || '', owner: (key.metadata && key.metadata.owner) || '' });
        if (page.list_complete) break;
        cursor = page.cursor;
      }
      const visible = can(user.role, 'operator') ? out : out.filter(item => item.owner === user.username);
      return json({ ok: true, count: visible.length, files: visible });
    }


    /* ---------------- jobs: تشغيل تلقائي بلا تدخل ---------------- */
    const jobKey = req.headers.get('x-job-key') || '';
    const jobOk = env.JOB_KEY && jobKey === env.JOB_KEY;

    if (path === '/job/pending') {
      if (!jobOk) return json({ ok: false, error: 'job key' }, 403);
      const list = await env.FILES.list({ prefix: 'in/', limit: 1000 });
      const ids = {};
      for (const key of list.keys) {
        const parts = key.name.split('/');
        if (parts.length < 3) continue;
        ids[parts[1]] = parts.slice(2).join('/');
      }
      const out = [];
      for (const id of Object.keys(ids)) {
        const done = await env.FILES.get('done/' + id);
        if (!done) out.push({ id: id, name: ids[id] });
      }
      return json({ ok: true, pending: out });
    }

    if (path === '/job/file') {
      if (!jobOk) return json({ ok: false, error: 'job key' }, 403);
      const id = (url.searchParams.get('id') || '').trim();
      if (!/^[a-z0-9]{6,20}$/.test(id)) return json({ ok: false, error: 'id' }, 400);
      const list = await env.FILES.list({ prefix: 'in/' + id + '/', limit: 1 });
      if (!list.keys.length) return new Response('missing', { status: 404, headers: cors() });
      const data = await env.FILES.get(list.keys[0].name, { type: 'arrayBuffer' });
      return bin(data);
    }

    if (path === '/job/done' && req.method === 'POST') {
      if (!jobOk) return json({ ok: false, error: 'job key' }, 403);
      const id = (url.searchParams.get('id') || '').trim();
      const outName = (url.searchParams.get('name') || '').trim();
      if (!/^[a-z0-9]{6,20}$/.test(id) || !outName) return json({ ok: false, error: 'params' }, 400);
      const body = await req.arrayBuffer();
      if (!body || !body.byteLength) return json({ ok: false, error: 'empty' }, 400);
      const at = new Date().toISOString();
      await env.FILES.put('fixed/' + id + '/' + outName, body, { metadata: { size: body.byteLength, at: at, job: true } });
      await env.FILES.put('done/' + id, JSON.stringify({ at: at, size: body.byteLength }), { expirationTtl: 30 * 24 * 60 * 60 });
      return json({ ok: true, id: id, name: 'fixed/' + id + '/' + outName, size: body.byteLength });
    }

    if (path === '/job/report' && req.method === 'POST') {
      if (!jobOk) return json({ ok: false, error: 'job key' }, 403);
      const id = (url.searchParams.get('id') || '').trim();
      if (!/^[a-z0-9]{6,20}$/.test(id)) return json({ ok: false, error: 'id' }, 400);
      const body = await req.text();
      await env.FILES.put('report/' + id + '.json', body, { metadata: { at: new Date().toISOString() } });
      return json({ ok: true });
    }

    if (path === '/job/redraw' && req.method === 'POST') {
      if (!jobOk) return json({ ok: false, error: 'job key' }, 403);
      const id = (url.searchParams.get('id') || '').trim();
      if (!/^[a-z0-9]{6,20}$/.test(id)) return json({ ok: false, error: 'id' }, 400);
      const body = await req.text();
      await env.FILES.put('redraw/' + id + '.json', body, { metadata: { at: new Date().toISOString() } });
      return json({ ok: true });
    }

    if (path === '/job/report') {
      const user = await session(env, req);
      if (!user) return json({ ok: false, error: 'no session' }, 401);
      const id = (url.searchParams.get('id') || '').trim();
      const raw = await env.FILES.get('report/' + id + '.json');
      const redraw = await env.FILES.get('redraw/' + id + '.json');
      return json({ ok: true, report: raw ? JSON.parse(raw) : null, redraw: redraw ? JSON.parse(redraw) : null });
    }

    return json({ ok: true, worker: 'khitta-api', version: 4 });
  }
};
