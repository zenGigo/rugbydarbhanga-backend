// Admin auth: password D1 me SHA-256 hash bankar rehta hai, file me kabhi nahi.
// Pehli baar setup code (hash D1 me) se owner apna password banata hai.
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hmacHex(key, text) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(key),
    {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(text));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
const b64e = s => btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const b64d = s => atob(s.replace(/-/g,'+').replace(/_/g,'/'));
async function getSetting(env, key) {
  const row = await env.DB.prepare('SELECT value FROM site_content WHERE key = ?').bind(key).first();
  return row ? String(row.value || '') : '';
}
async function setSetting(env, key, value) {
  await env.DB.prepare("INSERT INTO site_content (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(key, value).run();
}
async function makeToken(env) {
  const exp = String(Date.now() + 12 * 60 * 60 * 1000);
  return b64e(exp) + '.' + await hmacHex(await getSetting(env, 'admin_password_hash'), exp);
}
async function checkToken(env, request) {
  const token = (request.headers.get('authorization') || '').replace(/^Bearer /, '');
  const key = await getSetting(env, 'admin_password_hash');
  if (!token || !key) return false;
  const [expB64, sig] = token.split('.'); if (!expB64 || !sig) return false;
  let exp; try { exp = b64d(expB64); } catch { return false; }
  if (!/^\d+$/.test(exp) || Number(exp) < Date.now()) return false;
  const expect = await hmacHex(key, exp);
  if (sig.length !== expect.length) return false;
  let diff = 0; for (let i = 0; i < sig.length; i++) diff |= sig.charCodeAt(i) ^ expect.charCodeAt(i);
  return diff === 0;
}
async function verifyPassword(env, password) {
  if (!password) return false;
  const stored = await getSetting(env, 'admin_password_hash');
  return Boolean(stored) && (await sha256Hex(password)) === stored;
}

// Rugby Association of Darbhanga — Backend API (Cloudflare Worker + D1, free tier)
// Public: GET /api/health, /api/content | POST /api/contact
// Admin: setup (code se pehla password), login, settings, items CRUD, messages.

const CATEGORIES = ['committee','unit','document','activity','event','result','player','gallery','news'];
const SETTING_KEYS = ['tagline','about_text','president_name','president_message','office_address','phone','whatsapp','email','facebook','instagram'];

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json; charset=utf-8'}});
}
function cors(request) {
  const origin = request.headers.get('Origin') || '*';
  return {'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Methods':'GET, POST, PUT, DELETE, OPTIONS',
          'Access-Control-Allow-Headers':'Content-Type, Authorization', 'Access-Control-Max-Age':'86400'};
}
const withCors = (res, req) => { const o = new Response(res.body, res);
  Object.entries(cors(req)).forEach(([k,v]) => o.headers.set(k,v)); return o; };
async function readJson(req) { try { return await req.json(); } catch { return {}; } }
const rowItem = r => ({id:r.id, category:r.category, title:r.title, subtitle:r.subtitle||'',
  description:r.description||'', imageUrl:r.image_url||'', link:r.link||''});
function cleanUrl(v) { const s = String(v||'').trim(); if (!s) return '';
  try { return new URL(s).protocol === 'https:' ? s : null; } catch { return null; } }
const slugId = name => (String(name||'').toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-+|-+$/g,'') || 'item')
  + '-' + Date.now().toString(36);

async function publicContent(env) {
  const rows = (await env.DB.prepare('SELECT key, value FROM site_content').all()).results || [];
  const settings = {};
  rows.forEach(r => { if (SETTING_KEYS.includes(r.key)) settings[r.key] = r.value; });
  const items = ((await env.DB.prepare('SELECT * FROM items ORDER BY sort_order ASC, id ASC').all()).results || []).map(rowItem);
  return {settings, items};
}

async function handleApi(request, env) {
  const url = new URL(request.url);
  const parts = url.pathname.replace(/^\/api\//,'').split('/').filter(Boolean);
  const method = request.method;
  if (!env.DB) return json({ok:false, error:'Database connect nahi hai (D1 binding DB missing).'}, 500);
  try {
    if (method === 'GET' && parts[0] === 'health') return json({ok:true, service:'rugbydarbhanga-backend', time:new Date().toISOString()});
    if (method === 'GET' && parts[0] === 'content') return json({ok:true, ...(await publicContent(env))});
    if (method === 'POST' && parts[0] === 'contact') {
      const b = await readJson(request);
      if (!String(b.name||'').trim() || !String(b.message||'').trim())
        return json({ok:false, error:'Naam aur message dono chahiye.'}, 400);
      await env.DB.prepare('INSERT INTO messages (name, phone, email, message) VALUES (?,?,?,?)')
        .bind(String(b.name).slice(0,120), String(b.phone||'').slice(0,40),
              String(b.email||'').slice(0,120), String(b.message).slice(0,2000)).run();
      return json({ok:true});
    }
    if (method === 'GET' && parts[0] === 'admin' && parts[1] === 'status')
      return json({ok:true, passwordSet: Boolean(await getSetting(env,'admin_password_hash'))});
    if (method === 'POST' && parts[0] === 'admin' && parts[1] === 'setup') {
      if (await getSetting(env,'admin_password_hash'))
        return json({ok:false, error:'Password pehle se bana hai. Login karein.'}, 400);
      const b = await readJson(request);
      if (!b.password || String(b.password).length < 6)
        return json({ok:false, error:'Password kam se kam 6 akshar ka rakho.'}, 400);
      const setupHash = await getSetting(env,'admin_setup_hash');
      if (!setupHash || (await sha256Hex(String(b.code||''))) !== setupHash)
        return json({ok:false, error:'Setup code galat hai.'}, 401);
      await setSetting(env,'admin_password_hash', await sha256Hex(String(b.password)));
      return json({ok:true, token: await makeToken(env)});
    }
    if (method === 'POST' && parts[0] === 'admin' && parts[1] === 'login') {
      const b = await readJson(request);
      if (!(await verifyPassword(env, b.password || '')))
        return json({ok:false, error:'Galat password. Phir try karo.'}, 401);
      return json({ok:true, token: await makeToken(env)});
    }
    if (parts[0] === 'admin') {
      if (!(await checkToken(env, request))) return json({ok:false, error:'Admin login chahiye.'}, 401);
      if (method === 'POST' && parts[1] === 'change-password') {
        const b = await readJson(request);
        if (!b.next || String(b.next).length < 6) return json({ok:false, error:'Naya password kam se kam 6 akshar ka rakho.'}, 400);
        if (!(await verifyPassword(env, b.current || ''))) return json({ok:false, error:'Abhi wala password galat hai.'}, 401);
        await setSetting(env,'admin_password_hash', await sha256Hex(String(b.next)));
        return json({ok:true});
      }
      if (method === 'POST' && parts[1] === 'settings') {
        const b = await readJson(request);
        for (const k of SETTING_KEYS) if (b[k] !== undefined) await setSetting(env, k, String(b[k]).slice(0,4000));
        return json({ok:true});
      }
      if (method === 'GET' && parts[1] === 'messages') {
        const rows = (await env.DB.prepare('SELECT * FROM messages ORDER BY id DESC LIMIT 200').all()).results || [];
        return json({ok:true, messages: rows.map(r => ({id:r.id, name:r.name, phone:r.phone||'', email:r.email||'',
          message:r.message, createdAt:r.created_at}))});
      }
      if (method === 'POST' && parts[1] === 'items') {
        const b = await readJson(request);
        if (!CATEGORIES.includes(b.category)) return json({ok:false, error:'Galat category.'}, 400);
        if (!String(b.title||'').trim()) return json({ok:false, error:'Naam / Title chahiye.'}, 400);
        const imageUrl = cleanUrl(b.imageUrl), link = cleanUrl(b.link);
        if (imageUrl === null || link === null) return json({ok:false, error:'Photo/link https:// se shuru hona chahiye, ya khaali chhodo.'}, 400);
        const id = b.id && /^[a-z0-9-]+$/.test(b.id) ? b.id : slugId(b.title);
        const maxOrder = ((await env.DB.prepare('SELECT MAX(sort_order) AS m FROM items WHERE category=?').bind(b.category).first())||{}).m || 0;
        await env.DB.prepare(`INSERT INTO items (id, category, title, subtitle, description, image_url, link, sort_order)
          VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET category=excluded.category, title=excluded.title,
          subtitle=excluded.subtitle, description=excluded.description, image_url=excluded.image_url, link=excluded.link`)
          .bind(id, b.category, String(b.title).trim().slice(0,200), String(b.subtitle||'').slice(0,200),
                String(b.description||'').slice(0,4000), imageUrl, link, maxOrder+1).run();
        const row = await env.DB.prepare('SELECT * FROM items WHERE id=?').bind(id).first();
        return json({ok:true, item: rowItem(row)}, 201);
      }
      if (method === 'DELETE' && parts[1] === 'items' && parts[2]) {
        await env.DB.prepare('DELETE FROM items WHERE id=?').bind(parts[2]).run();
        return json({ok:true});
      }
    }
    return json({ok:false, error:'Not found.'}, 404);
  } catch (e) { return json({ok:false, error:'Server error: ' + (e.message || 'unknown')}, 500); }
}

export default { async fetch(request, env) {
  const url = new URL(request.url);
  if (request.method === 'OPTIONS') return withCors(new Response(null,{status:204}), request);
  let res;
  if (url.pathname === '/' || url.pathname === '/admin')
    res = new Response(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <title>Rugby Association of Darbhanga — Backend</title><body style="font-family:system-ui;max-width:640px;margin:40px auto;padding:0 16px;line-height:1.6">
      <h1>Rugby Association of Darbhanga — Backend API</h1><p>Backend chal raha hai. <a href="/api/health">/api/health</a> · <a href="/api/content">/api/content</a></p>
      <p>Admin Panel frontend website ke <code>admin.html</code> me hai.</p>`,
      {headers:{'content-type':'text/html; charset=utf-8'}});
  else if (url.pathname.startsWith('/api/')) res = await handleApi(request, env);
  else res = json({ok:false, error:'Not found.'}, 404);
  return withCors(res, request);
}};
