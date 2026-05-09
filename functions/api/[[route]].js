// functions/api/[[route]].js
// Varsity Live — Complete Backend API

const JWT_SECRET = 'varsity_live_secret_2024_x9kLm3nR7pQw';

async function sha256(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function b64url(obj) {
  return btoa(JSON.stringify(obj)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

async function hmacSha256(key, data) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(data));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}

async function signJWT(payload) {
  const header = b64url({ alg: 'HS256', typ: 'JWT' });
  const body = b64url({ ...payload, exp: Math.floor(Date.now() / 1000) + 7 * 86400 });
  const sig = await hmacSha256(JWT_SECRET, `${header}.${body}`);
  return `${header}.${body}.${sig}`;
}

async function verifyJWT(token) {
  try {
    const [h, b, s] = token.split('.');
    const expected = await hmacSha256(JWT_SECRET, `${h}.${b}`);
    if (s !== expected) return null;
    const payload = JSON.parse(atob(b.replace(/-/g, '+').replace(/_/g, '/')));
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization',
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json', ...CORS } });
}

function err(msg, status = 400) {
  return json({ error: msg }, status);
}

async function requireAuth(request) {
  const auth = request.headers.get('Authorization') || '';
  const token = auth.replace('Bearer ', '');
  if (!token) return null;
  return await verifyJWT(token);
}

async function initDB(db) {
  const statements = [
    `CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL, password TEXT NOT NULL, is_approved INTEGER DEFAULT 0, is_blocked INTEGER DEFAULT 0, is_admin INTEGER DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
    `CREATE TABLE IF NOT EXISTS streams (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, description TEXT DEFAULT '', stream_url TEXT NOT NULL, platform TEXT DEFAULT 'other', is_live INTEGER DEFAULT 1, started_at DATETIME DEFAULT CURRENT_TIMESTAMP, ended_at DATETIME)`,
    `CREATE TABLE IF NOT EXISTS live_viewers (id INTEGER PRIMARY KEY AUTOINCREMENT, stream_id INTEGER NOT NULL, user_id INTEGER NOT NULL, joined_at DATETIME DEFAULT CURRENT_TIMESTAMP, last_ping DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY (stream_id) REFERENCES streams(id), FOREIGN KEY (user_id) REFERENCES users(id))`,
    `CREATE TABLE IF NOT EXISTS signup_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ip_address TEXT NOT NULL, email TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
  ];
  for (const sql of statements) {
    await db.prepare(sql).run();
  }
  const adminHash = '240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9';
  const existing = await db.prepare('SELECT id FROM users WHERE email = ?').bind('admin@varsityqna.com').first();
  if (!existing) {
    await db.prepare('INSERT INTO users (name,email,password,is_approved,is_admin) VALUES (?,?,?,1,1)').bind('Admin', 'admin@varsityqna.com', adminHash).run();
  }
}

// ─── Auth ───────────────────────────────────
async function handleSignup(request, db) {
  const { name, email, password } = await request.json();
  if (!name || !email || !password) return err('All fields required');
  if (password.length < 6) return err('Password must be at least 6 characters');
  const ip = request.headers.get('CF-Connecting-IP') || '0.0.0.0';
  const existing = await db.prepare('SELECT id FROM signup_logs WHERE ip_address = ?').bind(ip).first();
  if (existing) return err('An account already exists from this device', 403);
  const hash = await sha256(password);
  try {
    const result = await db.prepare('INSERT INTO users (name,email,password) VALUES (?,?,?) RETURNING *').bind(name, email, hash).first();
    await db.prepare('INSERT INTO signup_logs (ip_address,email) VALUES (?,?)').bind(ip, email).run();
    const token = await signJWT({ id: result.id, email: result.email, is_admin: result.is_admin, is_approved: result.is_approved });
    return json({ token, user: { id: result.id, name: result.name, email: result.email, is_admin: result.is_admin, is_approved: result.is_approved, is_blocked: result.is_blocked } });
  } catch (e) {
    if (e.message && e.message.includes('UNIQUE')) return err('Email already in use');
    return err('Signup failed');
  }
}

async function handleLogin(request, db) {
  const { email, password } = await request.json();
  if (!email || !password) return err('Email and password required');
  const hash = await sha256(password);
  const user = await db.prepare('SELECT * FROM users WHERE email=? AND password=?').bind(email, hash).first();
  if (!user) return err('Invalid credentials', 401);
  if (user.is_blocked) return err('Your account has been blocked. Contact admin.', 403);
  const token = await signJWT({ id: user.id, email: user.email, is_admin: user.is_admin, is_approved: user.is_approved });
  return json({ token, user: { id: user.id, name: user.name, email: user.email, is_admin: user.is_admin, is_approved: user.is_approved, is_blocked: user.is_blocked } });
}

// ─── Stream ─────────────────────────────────
async function handleGetStream(db) {
  const stream = await db.prepare('SELECT * FROM streams WHERE is_live=1 ORDER BY started_at DESC LIMIT 1').first();
  if (!stream) return json({ active: false, stream: null, viewer_count: 0 });
  const viewers = await db.prepare('SELECT COUNT(*) as cnt FROM live_viewers WHERE stream_id=? AND last_ping > ?').bind(stream.id, new Date(Date.now() - 60000).toISOString()).first();
  return json({ active: true, stream, viewer_count: viewers.cnt });
}

// ─── Ping ───────────────────────────────────
async function handlePing(request, db, userId) {
  const stream = await db.prepare('SELECT id FROM streams WHERE is_live=1 LIMIT 1').first();
  if (!stream) return json({ active: false });
  const existing = await db.prepare('SELECT id FROM live_viewers WHERE stream_id=? AND user_id=?').bind(stream.id, userId).first();
  if (existing) {
    await db.prepare('UPDATE live_viewers SET last_ping=? WHERE id=?').bind(new Date().toISOString(), existing.id).run();
  } else {
    await db.prepare('INSERT INTO live_viewers (stream_id,user_id,last_ping) VALUES (?,?,?)').bind(stream.id, userId, new Date().toISOString()).run();
  }
  return json({ active: true });
}

// ─── Admin ──────────────────────────────────
async function handleAdminStats(db) {
  const totalUsers = await db.prepare('SELECT COUNT(*) as cnt FROM users').first();
  const approvedUsers = await db.prepare('SELECT COUNT(*) as cnt FROM users WHERE is_approved=1').first();
  const blockedUsers = await db.prepare('SELECT COUNT(*) as cnt FROM users WHERE is_blocked=1').first();
  const stream = await db.prepare('SELECT id FROM streams WHERE is_live=1 LIMIT 1').first();
  let currentViewers = 0;
  if (stream) {
    const v = await db.prepare('SELECT COUNT(*) as cnt FROM live_viewers WHERE stream_id=? AND last_ping > ?').bind(stream.id, new Date(Date.now() - 60000).toISOString()).first();
    currentViewers = v.cnt;
  }
  return json({ total_users: totalUsers.cnt, approved_users: approvedUsers.cnt, blocked_users: blockedUsers.cnt, current_viewers: currentViewers, is_live: !!stream });
}

async function handleAdminUsers(db) {
  const users = await db.prepare('SELECT id,name,email,is_approved,is_blocked,is_admin,created_at FROM users ORDER BY created_at DESC').all();
  return json(users.results);
}

async function handleAdminApprove(userId, db) {
  await db.prepare('UPDATE users SET is_approved=1, is_blocked=0 WHERE id=?').bind(userId).run();
  return json({ success: true });
}

async function handleAdminBlock(userId, db) {
  const user = await db.prepare('SELECT is_blocked FROM users WHERE id=?').bind(userId).first();
  await db.prepare('UPDATE users SET is_blocked=? WHERE id=?').bind(user.is_blocked ? 0 : 1, userId).run();
  return json({ blocked: !user.is_blocked });
}

async function handleAdminCreateStream(request, db) {
  const existing = await db.prepare('SELECT id FROM streams WHERE is_live=1').first();
  if (existing) return err('A stream is already live. End it first.', 400);
  const { title, stream_url, description, platform } = await request.json();
  if (!title || !stream_url) return err('Title and stream URL required');
  const result = await db.prepare('INSERT INTO streams (title,description,stream_url,platform) VALUES (?,?,?,?) RETURNING *').bind(title, description || '', stream_url, platform || 'other').first();
  return json(result, 201);
}

async function handleAdminEndStream(streamId, db) {
  await db.prepare('UPDATE streams SET is_live=0, ended_at=? WHERE id=?').bind(new Date().toISOString(), streamId).run();
  return json({ success: true });
}

// ═══════════════════════════════════════════
// MAIN ROUTER
// ═══════════════════════════════════════════
export async function onRequest(context) {
  const { request, env } = context;
  const db = env.DB;
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
  try { await initDB(db); } catch (e) { console.error('DB init:', e); }

  const url = new URL(request.url);
  let path = url.pathname.replace(/^\/api/, '').replace(/\/$/, '') || '/';
  const method = request.method;

  // Auth
  if (path === '/auth/signup' && method === 'POST') return handleSignup(request, db);
  if (path === '/auth/login' && method === 'POST') return handleLogin(request, db);

  // Public stream check
  if (path === '/stream' && method === 'GET') return handleGetStream(db);

  const user = await requireAuth(request);
  if (!user) return err('Unauthorized', 401);

  // Check if user is blocked
  const userRow = await db.prepare('SELECT is_blocked, is_approved FROM users WHERE id=?').bind(user.id).first();
  if (userRow && userRow.is_blocked) return err('Account blocked', 403);

  // Ping
  if (path === '/ping' && method === 'POST') return handlePing(request, db, user.id);

  // Admin routes
  if (path.startsWith('/admin')) {
    if (!user.is_admin) return err('Admin required', 403);
    if (path === '/admin/stats' && method === 'GET') return handleAdminStats(db);
    if (path === '/admin/users' && method === 'GET') return handleAdminUsers(db);
    const approveMatch = path.match(/^\/admin\/users\/(\d+)\/approve$/);
    if (approveMatch && method === 'PUT') return handleAdminApprove(approveMatch[1], db);
    const blockMatch = path.match(/^\/admin\/users\/(\d+)\/block$/);
    if (blockMatch && method === 'PUT') return handleAdminBlock(blockMatch[1], db);
    if (path === '/admin/stream' && method === 'POST') return handleAdminCreateStream(request, db);
    const endStreamMatch = path.match(/^\/admin\/stream\/(\d+)\/end$/);
    if (endStreamMatch && method === 'PUT') return handleAdminEndStream(endStreamMatch[1], db);
  }

  // User must be approved to access stream
  if (!userRow || !userRow.is_approved) return err('Account pending approval', 403);

  return err('Not found', 404);
}
