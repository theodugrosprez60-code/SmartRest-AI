/**
 * SmartRest AI — Backend
 * -----------------------------------------------------------------------
 * Serveur HTTP en Node.js pur (aucune dépendance npm à installer).
 * Fournit : fichiers statiques du front + API d'authentification complète
 * (inscription, connexion, déconnexion, session) + une route protégée de
 * démonstration pour le dashboard.
 *
 * Démarrage :   node server.js
 * Port par défaut : 3000  (modifiable via la variable d'env PORT)
 *
 * Stockage : fichiers JSON dans /data (suffisant pour un MVP / une démo
 * vendable à quelques dizaines de restaurants). Migration vers PostgreSQL
 * recommandée en production réelle — voir README.md, section "Aller plus loin".
 * -----------------------------------------------------------------------
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');

const SESSION_COOKIE = 'sr_session';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7; // 7 jours
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_MS = 1000 * 60 * 15; // 15 minutes

// ------------------------------------------------------------------ utils

function ensureDataFiles() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(USERS_FILE)) fs.writeFileSync(USERS_FILE, '[]');
  if (!fs.existsSync(SESSIONS_FILE)) fs.writeFileSync(SESSIONS_FILE, '{}');
}

function readJSON(file, fallback) {
  try {
    const raw = fs.readFileSync(file, 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    return fallback;
  }
}

function writeJSON(file, data) {
  fs.writeFileSync(file, JSON.stringify(data, null, 2));
}

function loadUsers() { return readJSON(USERS_FILE, []); }
function saveUsers(users) { writeJSON(USERS_FILE, users); }
function loadSessions() { return readJSON(SESSIONS_FILE, {}); }
function saveSessions(sessions) { writeJSON(SESSIONS_FILE, sessions); }

// mot de passe : scrypt (natif Node, pas de dépendance externe requise)
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const candidate = crypto.scryptSync(password, salt, 64).toString('hex');
  const a = Buffer.from(candidate, 'hex');
  const b = Buffer.from(hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function publicUser(user) {
  return { id: user.id, name: user.name, email: user.email, restaurantName: user.restaurantName, createdAt: user.createdAt };
}

// ------------------------------------------------------------- cookies

function parseCookies(req) {
  const header = req.headers.cookie;
  const out = {};
  if (!header) return out;
  header.split(';').forEach(pair => {
    const idx = pair.indexOf('=');
    if (idx === -1) return;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  });
  return out;
}

function setSessionCookie(res, token) {
  const maxAgeSec = Math.floor(SESSION_TTL_MS / 1000);
  // httpOnly + SameSite=Lax : le token n'est jamais accessible en JS côté
  // client, ce qui protège contre le vol de session par script malveillant (XSS).
  res.setHeader('Set-Cookie',
    `${SESSION_COOKIE}=${token}; Max-Age=${maxAgeSec}; Path=/; HttpOnly; SameSite=Lax`);
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Lax`);
}

// ------------------------------------------------------------- sessions

function createSession(userId) {
  const sessions = loadSessions();
  const token = crypto.randomBytes(32).toString('hex');
  sessions[token] = { userId, expiresAt: Date.now() + SESSION_TTL_MS };
  saveSessions(sessions);
  return token;
}

function destroySession(token) {
  const sessions = loadSessions();
  delete sessions[token];
  saveSessions(sessions);
}

function getUserFromRequest(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const sessions = loadSessions();
  const session = sessions[token];
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    delete sessions[token];
    saveSessions(sessions);
    return null;
  }
  const users = loadUsers();
  return users.find(u => u.id === session.userId) || null;
}

// ------------------------------------------------------- rate limiting

// Limite naive en mémoire : { "ip|email": { count, firstAttempt } }
const loginAttempts = new Map();

function isLockedOut(key) {
  const entry = loginAttempts.get(key);
  if (!entry) return false;
  if (entry.count >= MAX_LOGIN_ATTEMPTS && Date.now() - entry.firstAttempt < LOCKOUT_MS) {
    return true;
  }
  if (Date.now() - entry.firstAttempt >= LOCKOUT_MS) {
    loginAttempts.delete(key);
  }
  return false;
}

function registerFailedAttempt(key) {
  const entry = loginAttempts.get(key) || { count: 0, firstAttempt: Date.now() };
  entry.count += 1;
  loginAttempts.set(key, entry);
}

function clearAttempts(key) {
  loginAttempts.delete(key);
}

// ---------------------------------------------------------------- body

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    const MAX = 1e6; // 1MB max, anti-abuse simple
    req.on('data', chunk => {
      size += chunk.length;
      if (size > MAX) { reject(new Error('Payload too large')); req.destroy(); return; }
      data += chunk;
    });
    req.on('end', () => {
      if (!data) return resolve({});
      try { resolve(JSON.parse(data)); }
      catch (e) { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function sendJSON(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

// ------------------------------------------------------------ API routes

async function handleRegister(req, res) {
  let body;
  try { body = await readBody(req); } catch { return sendJSON(res, 400, { error: 'Requête invalide.' }); }

  const name = (body.name || '').trim();
  const restaurantName = (body.restaurantName || '').trim();
  const email = (body.email || '').trim().toLowerCase();
  const password = body.password || '';

  if (!name || name.length < 2) return sendJSON(res, 400, { error: 'Merci d\'indiquer votre nom.' });
  if (!isValidEmail(email)) return sendJSON(res, 400, { error: 'Adresse email invalide.' });
  if (password.length < 8) return sendJSON(res, 400, { error: 'Le mot de passe doit contenir au moins 8 caractères.' });

  const users = loadUsers();
  if (users.some(u => u.email === email)) {
    return sendJSON(res, 409, { error: 'Un compte existe déjà avec cet email.' });
  }

  const user = {
    id: crypto.randomUUID(),
    name,
    restaurantName: restaurantName || 'Mon restaurant',
    email,
    passwordHash: hashPassword(password),
    createdAt: new Date().toISOString(),
  };
  users.push(user);
  saveUsers(users);

  const token = createSession(user.id);
  setSessionCookie(res, token);
  return sendJSON(res, 201, { user: publicUser(user) });
}

async function handleLogin(req, res) {
  let body;
  try { body = await readBody(req); } catch { return sendJSON(res, 400, { error: 'Requête invalide.' }); }

  const email = (body.email || '').trim().toLowerCase();
  const password = body.password || '';
  const ip = req.socket.remoteAddress || 'unknown';
  const attemptKey = `${ip}|${email}`;

  if (isLockedOut(attemptKey)) {
    return sendJSON(res, 429, { error: 'Trop de tentatives. Réessayez dans quelques minutes.' });
  }

  if (!isValidEmail(email) || !password) {
    registerFailedAttempt(attemptKey);
    return sendJSON(res, 400, { error: 'Email ou mot de passe incorrect.' });
  }

  const users = loadUsers();
  const user = users.find(u => u.email === email);

  // Message volontairement identique dans les deux cas (email inconnu /
  // mauvais mot de passe) pour ne pas révéler si un email est enregistré.
  if (!user || !verifyPassword(password, user.passwordHash)) {
    registerFailedAttempt(attemptKey);
    return sendJSON(res, 401, { error: 'Email ou mot de passe incorrect.' });
  }

  clearAttempts(attemptKey);
  const token = createSession(user.id);
  setSessionCookie(res, token);
  return sendJSON(res, 200, { user: publicUser(user) });
}

function handleLogout(req, res) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (token) destroySession(token);
  clearSessionCookie(res);
  return sendJSON(res, 200, { success: true });
}

function handleMe(req, res) {
  const user = getUserFromRequest(req);
  if (!user) return sendJSON(res, 401, { error: 'Non authentifié.' });
  return sendJSON(res, 200, { user: publicUser(user) });
}

// Route protégée de démonstration : montre comment brancher une vraie
// donnée métier derrière l'authentification (le dashboard front l'appelle).
function handleDashboardSummary(req, res) {
  const user = getUserFromRequest(req);
  if (!user) return sendJSON(res, 401, { error: 'Non authentifié.' });

  return sendJSON(res, 200, {
    restaurantName: user.restaurantName,
    kpis: {
      coversToday: 32,
      revenueEstimated: 2140,
      occupancyRate: 0.78,
      noShowRate: 0.032,
    },
    reservationsToday: [
      { time: '19:00', table: 'Terrasse 3', party: 2, guest: 'Martin', status: 'confirmed' },
      { time: '19:30', table: 'Salle A 5', party: 4, guest: 'Nguyen', status: 'confirmed' },
      { time: '19:30', table: 'Bar 1', party: 2, guest: 'Client inconnu', status: 'risk' },
      { time: '20:00', table: 'Salle B 2', party: 5, guest: 'Lefebvre', status: 'confirmed' },
    ],
    alerts: [
      { type: 'review', message: 'Nouvel avis négatif à traiter (2/5 étoiles).' },
      { type: 'menu', message: 'Marge du Risotto aux cèpes sous le seuil recommandé.' },
    ],
  });
}

// --------------------------------------------------------- static files

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

function serveStatic(req, res, pathname) {
  let filePath = pathname === '/' ? '/index.html' : pathname;
  // sécurité anti path-traversal : on résout et on vérifie que le résultat
  // reste bien à l'intérieur de PUBLIC_DIR avant de servir quoi que ce soit.
  const resolved = path.normalize(path.join(PUBLIC_DIR, filePath));
  if (!resolved.startsWith(PUBLIC_DIR)) {
    return sendJSON(res, 403, { error: 'Interdit.' });
  }
  fs.readFile(resolved, (err, content) => {
    if (err) {
      // fallback SPA-like : pages inconnues -> 404 propre (pas de crash serveur)
      res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end('<h1>404</h1><p>Page introuvable. <a href="/">Retour à l\'accueil</a></p>');
    }
    const ext = path.extname(resolved);
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'X-Content-Type-Options': 'nosniff',
    });
    res.end(content);
  });
}

// --------------------------------------------------------------- server

ensureDataFiles();

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;

  // en-têtes de sécurité de base sur toutes les réponses
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  try {
    if (pathname === '/api/auth/register' && req.method === 'POST') return await handleRegister(req, res);
    if (pathname === '/api/auth/login' && req.method === 'POST') return await handleLogin(req, res);
    if (pathname === '/api/auth/logout' && req.method === 'POST') return handleLogout(req, res);
    if (pathname === '/api/auth/me' && req.method === 'GET') return handleMe(req, res);
    if (pathname === '/api/dashboard/summary' && req.method === 'GET') return handleDashboardSummary(req, res);

    if (pathname.startsWith('/api/')) {
      return sendJSON(res, 404, { error: 'Route API inconnue.' });
    }

    return serveStatic(req, res, pathname);
  } catch (err) {
    console.error('Erreur serveur:', err);
    return sendJSON(res, 500, { error: 'Erreur serveur interne.' });
  }
});

server.listen(PORT, () => {
  console.log(`SmartRest AI backend lancé sur http://localhost:${PORT}`);
});
