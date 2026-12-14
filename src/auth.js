// Admin auth: password D1 me SHA-256 hash bankar rehta hai, file me kabhi nahi.
// Pehli baar setup code (hash D1 me) se owner apna password banata hai.
export async function sha256Hex(text) {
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
export async function getSetting(env, key) {
  const row = await env.DB.prepare('SELECT value FROM site_content WHERE key = ?').bind(key).first();
  return row ? String(row.value || '') : '';
}
export async function setSetting(env, key, value) {
  await env.DB.prepare("INSERT INTO site_content (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(key, value).run();
}
export async function makeToken(env) {
  const exp = String(Date.now() + 12 * 60 * 60 * 1000);
  return b64e(exp) + '.' + await hmacHex(await getSetting(env, 'admin_password_hash'), exp);
}
export async function checkToken(env, request) {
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
export async function verifyPassword(env, password) {
  if (!password) return false;
  const stored = await getSetting(env, 'admin_password_hash');
  return Boolean(stored) && (await sha256Hex(password)) === stored;
}
