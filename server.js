// GusTalk — media sosial mahasiswa UIN K.H. Abdurrahman Wahid Pekalongan.
// Express + Neon Postgres (pola yang sama dengan KomikZone).
// Dibuat oleh: Didi Purnomo, Mahasiswa Informatika, UIN K.H. Abdurrahman Wahid Pekalongan.
const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '256kb' }));

let _sql = null;
function sql() {
  if (!process.env.DATABASE_URL) return null;
  if (!_sql) {
    const { neon } = require('@neondatabase/serverless');
    _sql = neon(process.env.DATABASE_URL);
  }
  return _sql;
}
const SECRET = process.env.SESSION_SECRET ||
  crypto.createHash('sha256').update(process.env.DATABASE_URL || 'gustalk-dev').digest('hex');

let _init = null;
function init() {
  if (_init) return _init;
  const s = sql();
  _init = (async () => {
    await s`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,
      nama TEXT NOT NULL, nim TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL,
      fakultas TEXT, prodi TEXT, bio TEXT DEFAULT '', pass_hash TEXT NOT NULL,
      salt TEXT NOT NULL, created_at BIGINT NOT NULL)`;
    await s`CREATE TABLE IF NOT EXISTS posts(id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL, teks TEXT NOT NULL, created_at BIGINT NOT NULL)`;
    await s`CREATE TABLE IF NOT EXISTS likes(user_id INTEGER NOT NULL, post_id INTEGER NOT NULL,
      PRIMARY KEY(user_id, post_id))`;
    await s`CREATE TABLE IF NOT EXISTS comments(id SERIAL PRIMARY KEY,
      post_id INTEGER NOT NULL, user_id INTEGER NOT NULL, teks TEXT NOT NULL,
      created_at BIGINT NOT NULL)`;
    await s`CREATE TABLE IF NOT EXISTS follows(follower_id INTEGER NOT NULL,
      followee_id INTEGER NOT NULL, PRIMARY KEY(follower_id, followee_id))`;
    await s`ALTER TABLE users ADD COLUMN IF NOT EXISTS warna TEXT DEFAULT ''`;
    await s`ALTER TABLE users ADD COLUMN IF NOT EXISTS foto TEXT DEFAULT ''`;
    await s`CREATE TABLE IF NOT EXISTS messages(id SERIAL PRIMARY KEY,
      from_id INTEGER NOT NULL, to_id INTEGER NOT NULL, teks TEXT NOT NULL,
      created_at BIGINT NOT NULL, read_at BIGINT DEFAULT 0)`;
  })();
  return _init;
}

const hashPw = (pw, salt) => crypto.pbkdf2Sync(pw, Buffer.from(salt, 'hex'), 100000, 32, 'sha256').toString('hex');
const now = () => Math.floor(Date.now() / 1000);

function makeToken(uid) {
  const exp = now() + 30 * 86400;
  const msg = `${uid}.${exp}`;
  const sig = crypto.createHmac('sha256', SECRET).update(msg).digest('hex');
  return `${msg}.${sig}`;
}
function parseToken(tok) {
  try {
    const [uid, exp, sig] = String(tok).split('.');
    const want = crypto.createHmac('sha256', SECRET).update(`${uid}.${exp}`).digest('hex');
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want)) || Number(exp) < now()) return null;
    return Number(uid);
  } catch { return null; }
}
function me(req) {
  const m = /(?:^|;\s*)kanca_sesi=([0-9a-f.]+)/.exec(req.headers.cookie || '');
  return m ? parseToken(m[1]) : null;
}
const setCookie = (res, tok) => res.setHeader('Set-Cookie',
  `kanca_sesi=${tok}; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax`);

async function pubUser(s, r, meId, withCounts) {
  const u = { id: r.id, nama: r.nama, username: r.username, fakultas: r.fakultas, prodi: r.prodi, bio: r.bio || '', warna: r.warna || '', foto: r.foto || '' };
  if (withCounts) {
    const [a] = await s`SELECT COUNT(*)::int n FROM follows WHERE followee_id=${r.id}`;
    const [b] = await s`SELECT COUNT(*)::int n FROM follows WHERE follower_id=${r.id}`;
    const [c2] = await s`SELECT COUNT(*)::int n FROM posts WHERE user_id=${r.id}`;
    u.ikut = a.n; u.mengikuti = b.n; u.npost = c2.n;
    if (meId != null) {
      const d = await s`SELECT 1 x FROM follows WHERE follower_id=${meId} AND followee_id=${r.id}`;
      u.diikuti = d.length > 0;
    }
  }
  return u;
}
async function pubPost(s, r, meId) {
  const [a] = await s`SELECT COUNT(*)::int n FROM likes WHERE post_id=${r.id}`;
  const [b] = await s`SELECT COUNT(*)::int n FROM comments WHERE post_id=${r.id}`;
  let liked = false;
  if (meId) { const d = await s`SELECT 1 x FROM likes WHERE user_id=${meId} AND post_id=${r.id}`; liked = d.length > 0; }
  return { id: r.id, teks: r.teks, ts: Number(r.created_at), likes: a.n, komentar: b.n, liked,
    milikku: !!meId && r.user_id === meId,
    user: { id: r.user_id, nama: r.nama, username: r.username, fakultas: r.fakultas, prodi: r.prodi, warna: r.warna || '', foto: r.foto || '' } };
}
const POSTQ = `SELECT p.*, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto FROM posts p JOIN users u ON u.id=p.user_id`;

const RL = {};
function rateOk(key, limit, windowSec = 60) {
  const t = now();
  RL[key] = (RL[key] || []).filter(x => t - x < windowSec);
  if (RL[key].length >= limit) return false;
  RL[key].push(t); return true;
}
function needDb(res) {
  if (!sql()) { res.status(503).json({ error: 'Database belum tersambung' }); return false; }
  return true;
}
async function needAuth(req, res) {
  const s = sql(); const uid = me(req);
  if (!uid) { res.status(401).json({ error: 'belum masuk' }); return null; }
  const rows = await s`SELECT * FROM users WHERE id=${uid}`;
  if (!rows.length) { res.status(401).json({ error: 'belum masuk' }); return null; }
  return rows[0];
}
const wrap = fn => async (req, res) => {
  try { if (!needDb(res)) return; await init(); await fn(req, res); }
  catch (e) { console.error(e); res.status(500).json({ error: 'server error' }); }
};

app.post('/api/daftar', wrap(async (req, res) => {
  const s = sql(); const d = req.body || {};
  const nama = String(d.nama || '').trim(), nim = String(d.nim || '').trim();
  const username = String(d.username || '').trim().toLowerCase(), pw = String(d.password || '');
  if (nama.length < 3) return res.status(400).json({ error: 'Nama terlalu pendek' });
  if (!/^\d{8,12}$/.test(nim)) return res.status(400).json({ error: 'NIM harus 8-12 digit angka' });
  if (!/^[a-z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: 'Username 3-20 huruf kecil/angka/underscore' });
  if (pw.length < 6) return res.status(400).json({ error: 'Password minimal 6 karakter' });
  if ((await s`SELECT 1 x FROM users WHERE nim=${nim}`).length) return res.status(400).json({ error: 'NIM sudah terdaftar' });
  if ((await s`SELECT 1 x FROM users WHERE username=${username}`).length) return res.status(400).json({ error: 'Username sudah dipakai' });
  const salt = crypto.randomBytes(16).toString('hex');
  const rows = await s`INSERT INTO users(nama,nim,username,fakultas,prodi,pass_hash,salt,created_at)
    VALUES(${nama},${nim},${username},${d.fakultas || ''},${d.prodi || ''},${hashPw(pw, salt)},${salt},${now()}) RETURNING id`;
  setCookie(res, makeToken(rows[0].id));
  res.json({ ok: true });
}));

app.post('/api/masuk', wrap(async (req, res) => {
  const s = sql(); const d = req.body || {};
  const ident = String(d.ident || '').trim().toLowerCase(), pw = String(d.password || '');
  const rows = await s`SELECT * FROM users WHERE username=${ident} OR nim=${ident}`;
  const r = rows[0];
  if (!r || hashPw(pw, r.salt) !== r.pass_hash) return res.status(401).json({ error: 'Username/NIM atau password salah' });
  setCookie(res, makeToken(r.id));
  res.json({ ok: true });
}));

app.post('/api/keluar', (req, res) => {
  res.setHeader('Set-Cookie', 'kanca_sesi=; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/saya', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const out = await pubUser(s, u, u.id, true);
  out.nim = u.nim;
  res.json({ user: out });
}));

app.get('/api/feed', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  let rows;
  if (req.query.tab === 'mengikuti') {
    rows = await s`SELECT p.*, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto FROM posts p JOIN users u ON u.id=p.user_id
      WHERE p.user_id=${u.id} OR p.user_id IN (SELECT followee_id FROM follows WHERE follower_id=${u.id})
      ORDER BY p.id DESC LIMIT 100`;
  } else {
    rows = await s`SELECT p.*, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto FROM posts p JOIN users u ON u.id=p.user_id
      ORDER BY p.id DESC LIMIT 100`;
  }
  const out = [];
  for (const r of rows) out.push(await pubPost(s, r, u.id));
  res.json({ posts: out });
}));

app.post('/api/post', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const teks = String((req.body || {}).teks || '').trim();
  if (teks.length < 1) return res.status(400).json({ error: 'Postingan kosong' });
  if (teks.length > 500) return res.status(400).json({ error: 'Maksimal 500 karakter' });
  if (!rateOk(`post:${u.id}`, 10)) return res.status(429).json({ error: 'Terlalu cepat, pelan-pelan ya' });
  const rows = await s`INSERT INTO posts(user_id,teks,created_at) VALUES(${u.id},${teks},${now()}) RETURNING id`;
  const r = await s`SELECT p.*, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=${rows[0].id}`;
  res.json({ post: await pubPost(s, r[0], u.id) });
}));

app.get('/api/post/:id', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const r = await s`SELECT p.*, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto FROM posts p JOIN users u ON u.id=p.user_id WHERE p.id=${Number(req.params.id)}`;
  if (!r.length) return res.status(404).json({ error: 'tidak ditemukan' });
  const out = await pubPost(s, r[0], u.id);
  const coms = await s`SELECT cm.*, u.nama, u.username, u.foto FROM comments cm JOIN users u ON u.id=cm.user_id
    WHERE cm.post_id=${Number(req.params.id)} ORDER BY cm.id`;
  out.comments = coms.map(x => ({ id: x.id, teks: x.teks, ts: Number(x.created_at),
    user: { nama: x.nama, username: x.username, foto: x.foto || '' } }));
  res.json({ post: out });
}));

app.delete('/api/post/:id', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const id = Number(req.params.id);
  const r = await s`SELECT * FROM posts WHERE id=${id}`;
  if (!r.length) return res.status(404).json({ error: 'tidak ditemukan' });
  if (r[0].user_id !== u.id) return res.status(403).json({ error: 'bukan postinganmu' });
  await s`DELETE FROM likes WHERE post_id=${id}`;
  await s`DELETE FROM comments WHERE post_id=${id}`;
  await s`DELETE FROM posts WHERE id=${id}`;
  res.json({ ok: true });
}));

app.post('/api/like', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const pid = Number((req.body || {}).post_id);
  if (!(await s`SELECT 1 x FROM posts WHERE id=${pid}`).length) return res.status(404).json({ error: 'tidak ditemukan' });
  let liked;
  if ((await s`SELECT 1 x FROM likes WHERE user_id=${u.id} AND post_id=${pid}`).length) {
    await s`DELETE FROM likes WHERE user_id=${u.id} AND post_id=${pid}`; liked = false;
  } else {
    await s`INSERT INTO likes(user_id,post_id) VALUES(${u.id},${pid})`; liked = true;
  }
  const [a] = await s`SELECT COUNT(*)::int n FROM likes WHERE post_id=${pid}`;
  res.json({ liked, likes: a.n });
}));

app.post('/api/komentar', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const pid = Number((req.body || {}).post_id), teks = String((req.body || {}).teks || '').trim();
  if (!teks || teks.length > 300) return res.status(400).json({ error: 'Komentar 1-300 karakter' });
  if (!(await s`SELECT 1 x FROM posts WHERE id=${pid}`).length) return res.status(404).json({ error: 'tidak ditemukan' });
  if (!rateOk(`com:${u.id}`, 20)) return res.status(429).json({ error: 'Terlalu cepat' });
  await s`INSERT INTO comments(post_id,user_id,teks,created_at) VALUES(${pid},${u.id},${teks},${now()})`;
  res.json({ ok: true });
}));

app.post('/api/follow', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const un = String((req.body || {}).username || '').toLowerCase();
  const r = await s`SELECT * FROM users WHERE username=${un}`;
  if (!r.length) return res.status(404).json({ error: 'tidak ditemukan' });
  if (r[0].id === u.id) return res.status(400).json({ error: 'tidak bisa mengikuti diri sendiri' });
  let fol;
  if ((await s`SELECT 1 x FROM follows WHERE follower_id=${u.id} AND followee_id=${r[0].id}`).length) {
    await s`DELETE FROM follows WHERE follower_id=${u.id} AND followee_id=${r[0].id}`; fol = false;
  } else {
    await s`INSERT INTO follows(follower_id,followee_id) VALUES(${u.id},${r[0].id})`; fol = true;
  }
  res.json({ mengikuti: fol });
}));

app.post('/api/profil', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const d = req.body || {};
  const nama = String(d.nama ?? u.nama).trim();
  const fakultas = String(d.fakultas ?? u.fakultas ?? '').trim().slice(0, 80);
  const prodi = String(d.prodi ?? u.prodi ?? '').trim().slice(0, 60);
  const bio = String(d.bio ?? u.bio ?? '').trim().slice(0, 160);
  const warna = /^#[0-9a-fA-F]{6}$/.test(String(d.warna || '')) ? String(d.warna) : (u.warna || '');
  let foto = u.foto || '';
  if (Object.prototype.hasOwnProperty.call(d, 'foto')) {
    const f = String(d.foto || '');
    if (f === '') foto = '';
    else if (f.startsWith('data:image/') && f.length < 200000) foto = f;
  }
  if (nama.length < 3) return res.status(400).json({ error: 'Nama terlalu pendek' });
  await s`UPDATE users SET nama=${nama}, fakultas=${fakultas}, prodi=${prodi}, bio=${bio}, warna=${warna}, foto=${foto} WHERE id=${u.id}`;
  const rows = await s`SELECT * FROM users WHERE id=${u.id}`;
  const out = await pubUser(s, rows[0], u.id, true);
  out.nim = rows[0].nim;
  res.json({ user: out });
}));

app.post('/api/password', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const d = req.body || {};
  const lama = String(d.lama || ''), baru = String(d.baru || '');
  if (hashPw(lama, u.salt) !== u.pass_hash) return res.status(400).json({ error: 'Password lama salah' });
  if (baru.length < 6) return res.status(400).json({ error: 'Password baru minimal 6 karakter' });
  const salt = crypto.randomBytes(16).toString('hex');
  await s`UPDATE users SET pass_hash=${hashPw(baru, salt)}, salt=${salt} WHERE id=${u.id}`;
  res.json({ ok: true });
}));

app.post('/api/hapus-akun', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const pw = String((req.body || {}).password || '');
  if (hashPw(pw, u.salt) !== u.pass_hash) return res.status(400).json({ error: 'Password salah' });
  await s`DELETE FROM likes WHERE user_id=${u.id} OR post_id IN (SELECT id FROM posts WHERE user_id=${u.id})`;
  await s`DELETE FROM comments WHERE user_id=${u.id} OR post_id IN (SELECT id FROM posts WHERE user_id=${u.id})`;
  await s`DELETE FROM follows WHERE follower_id=${u.id} OR followee_id=${u.id}`;
  await s`DELETE FROM posts WHERE user_id=${u.id}`;
  await s`DELETE FROM users WHERE id=${u.id}`;
  res.setHeader('Set-Cookie', 'kanca_sesi=; Path=/; Max-Age=0');
  res.json({ ok: true });
}));

app.post('/api/bio', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const bio = String((req.body || {}).bio || '').trim().slice(0, 160);
  await s`UPDATE users SET bio=${bio} WHERE id=${u.id}`;
  res.json({ ok: true });
}));

app.get('/api/user/:username', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const r = await s`SELECT * FROM users WHERE username=${req.params.username}`;
  if (!r.length) return res.status(404).json({ error: 'tidak ditemukan' });
  const rows = await s`SELECT p.*, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto FROM posts p JOIN users u ON u.id=p.user_id
    WHERE p.user_id=${r[0].id} ORDER BY p.id DESC LIMIT 100`;
  const out = [];
  for (const x of rows) out.push(await pubPost(s, x, u.id));
  res.json({ user: await pubUser(s, r[0], u.id, true), posts: out });
}));

app.get('/api/cari', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const q = '%' + String(req.query.q || '') + '%';
  const rows = await s`SELECT * FROM users WHERE nama ILIKE ${q} OR username ILIKE ${q} LIMIT 20`;
  const out = [];
  for (const r of rows) out.push(await pubUser(s, r, u.id, true));
  res.json({ users: out });
}));

app.get('/api/trending', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const rows = await s`SELECT teks FROM posts WHERE created_at>${now() - 7 * 86400} ORDER BY id DESC LIMIT 500`;
  const cnt = {};
  for (const r of rows) for (const m of r.teks.toLowerCase().matchAll(/#(\w+)/g)) cnt[m[1]] = (cnt[m[1]] || 0) + 1;
  const top = Object.entries(cnt).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([tag, n]) => ({ tag, n }));
  res.json({ tags: top });
}));

/* ---------- DM / inbox ---------- */
app.get('/api/dm/unread', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const [a] = await s`SELECT COUNT(*)::int n FROM messages WHERE to_id=${u.id} AND read_at=0`;
  res.json({ unread: a.n });
}));

app.get('/api/dm', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const rows = await s`SELECT u.id, u.nama, u.username, u.fakultas, u.prodi, u.warna, u.foto,
      m.teks AS last_teks, m.created_at AS last_ts, m.from_id,
      (SELECT COUNT(*)::int FROM messages x WHERE x.from_id=u.id AND x.to_id=${u.id} AND x.read_at=0) AS unread
    FROM users u JOIN messages m ON m.id = (
      SELECT id FROM messages WHERE (from_id=${u.id} AND to_id=u.id) OR (from_id=u.id AND to_id=${u.id})
      ORDER BY id DESC LIMIT 1)
    ORDER BY m.id DESC`;
  res.json({ chats: rows.map(r => ({ user: { id: r.id, nama: r.nama, username: r.username, fakultas: r.fakultas, prodi: r.prodi, warna: r.warna || '', foto: r.foto || '' },
    last: r.last_teks, ts: Number(r.last_ts), dariku: r.from_id === u.id, unread: r.unread })) });
}));

app.get('/api/dm/:username', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const r = await s`SELECT * FROM users WHERE username=${req.params.username}`;
  if (!r.length) return res.status(404).json({ error: 'tidak ditemukan' });
  const them = r[0];
  await s`UPDATE messages SET read_at=${now()} WHERE from_id=${them.id} AND to_id=${u.id} AND read_at=0`;
  const rows = await s`SELECT * FROM messages WHERE (from_id=${u.id} AND to_id=${them.id}) OR (from_id=${them.id} AND to_id=${u.id})
    ORDER BY id DESC LIMIT 200`;
  const msgs = rows.reverse().map(x => ({ id: x.id, teks: x.teks, ts: Number(x.created_at), dariku: x.from_id === u.id }));
  res.json({ user: await pubUser(s, them, u.id, true), messages: msgs });
}));

app.post('/api/dm', wrap(async (req, res) => {
  const s = sql(); const u = await needAuth(req, res); if (!u) return;
  const un = String((req.body || {}).username || '').toLowerCase();
  const teks = String((req.body || {}).teks || '').trim();
  if (!teks || teks.length > 1000) return res.status(400).json({ error: 'Pesan 1-1000 karakter' });
  const r = await s`SELECT * FROM users WHERE username=${un}`;
  if (!r.length) return res.status(404).json({ error: 'tidak ditemukan' });
  if (r[0].id === u.id) return res.status(400).json({ error: 'tidak bisa kirim pesan ke diri sendiri' });
  if (!rateOk(`dm:${u.id}`, 30)) return res.status(429).json({ error: 'Terlalu cepat' });
  await s`INSERT INTO messages(from_id,to_id,teks,created_at) VALUES(${u.id},${r[0].id},${teks},${now()})`;
  res.json({ ok: true });
}));

module.exports = app;
if (require.main === module) app.listen(3000, () => console.log('GusTalk dev on :3000'));
