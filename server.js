'use strict';

/**
 * Zoha Law Associates — protected website server.
 *
 * EVERY page (except the login screen itself) requires a valid session
 * obtained by signing in with the admin user and password.
 *
 * Credentials (override via environment variables):
 *   ADMIN_USER       default: admin
 *   ADMIN_PASSWORD   default: password
 *   SESSION_SECRET   random per boot unless provided
 *   PORT             default: 3000
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const querystring = require('querystring');

const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'password';
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY = 64 * 1024; // 64 KB form bodies
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // throttle window
const LOGIN_MAX_ATTEMPTS = 10; // per IP per window

// Paths reachable WITHOUT a session (the login screen and its assets).
const PUBLIC_PATHS = new Set(['/login', '/login.css', '/login.js']);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};

const sessions = new Map(); // token -> expiry (epoch ms)
const loginLog = new Map(); // ip -> { count, windowStart }

/* ------------------------------ helpers ------------------------------ */

function sha256(str) {
  return crypto.createHash('sha256').update(String(str)).digest();
}

function secureEqual(a, b) {
  return crypto.timingSafeEqual(sha256(a), sha256(b));
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    out[part.slice(0, idx).trim()] = decodeURIComponent(
      part.slice(idx + 1).trim()
    );
  }
  return out;
}

function getSessionToken(req) {
  const token = parseCookies(req.headers.cookie || '').session;
  if (!token || !/^[a-f0-9]{64}$/.test(token)) return null;
  const exp = sessions.get(token);
  if (exp === undefined) return null;
  if (exp < Date.now()) {
    sessions.delete(token);
    return null;
  }
  return token;
}

function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) return String(fwd).split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

function isThrottled(ip) {
  const now = Date.now();
  let rec = loginLog.get(ip);
  if (!rec || now - rec.windowStart > LOGIN_WINDOW_MS) {
    rec = { count: 0, windowStart: now };
    loginLog.set(ip, rec);
  }
  rec.count += 1;
  return rec.count > LOGIN_MAX_ATTEMPTS;
}

function securityHeaders() {
  return {
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'same-origin',
    'Content-Security-Policy':
      "default-src 'self'; img-src 'self' data:; style-src 'self'; " +
      "script-src 'self'; font-src 'self'; base-uri 'self'; form-action 'self'",
  };
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, Object.assign(securityHeaders(), headers));
  res.end(body);
}

function redirect(res, location, headers = {}) {
  send(
    res,
    302,
    '',
    Object.assign({ Location: location, 'Cache-Control': 'no-store' }, headers)
  );
}

function sessionCookie(token, req) {
  const secure =
    req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  return (
    'session=' +
    token +
    '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' +
    Math.floor(SESSION_TTL_MS / 1000) +
    secure
  );
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new Error('body too large'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function resolveFile(urlPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(urlPath);
  } catch {
    return null;
  }
  if (decoded === '/') decoded = '/index.html';
  const rel = path.normalize(decoded).replace(/^[/\\]+/, '');
  if (rel.includes('..')) return null;
  const full = path.join(PUBLIC_DIR, rel);
  if (full !== PUBLIC_DIR && !full.startsWith(PUBLIC_DIR + path.sep)) {
    return null;
  }
  return full;
}

function serveStatic(req, res, pathname) {
  const file = resolveFile(pathname);
  if (!file) {
    return send(res, 404, 'Not Found', {
      'Content-Type': 'text/plain; charset=utf-8',
    });
  }
  fs.stat(file, (err, st) => {
    if (err || !st.isFile()) {
      return send(res, 404, 'Not Found', {
        'Content-Type': 'text/plain; charset=utf-8',
      });
    }
    const ext = path.extname(file).toLowerCase();
    const type = MIME[ext] || 'application/octet-stream';
    const headers = Object.assign(securityHeaders(), {
      'Content-Type': type,
      'Content-Length': st.size,
      'Cache-Control':
        ext === '.html' ? 'no-store' : 'public, max-age=3600',
    });
    if (req.method === 'HEAD') {
      res.writeHead(200, headers);
      return res.end();
    }
    res.writeHead(200, headers);
    fs.createReadStream(file).pipe(res);
  });
}

/* ------------------------------ routes ------------------------------ */

async function handleLogin(req, res) {
  const ip = clientIp(req);
  if (isThrottled(ip)) {
    return send(
      res,
      429,
      '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">' +
        '<title>Too many attempts</title></head><body style="font-family:' +
        'Georgia,serif;background:#0e1626;color:#f7f4ee;display:grid;' +
        'place-items:center;height:100vh;margin:0"><div style="text-align:' +
        'center"><h1>Too many attempts</h1><p>Please wait a few minutes ' +
        'and try again.</p><a href="/login" style="color:#c8a45c">Back to ' +
        'sign in</a></div></body></html>',
      { 'Content-Type': MIME['.html'], 'Cache-Control': 'no-store' }
    );
  }

  let body = '';
  try {
    body = await readBody(req);
  } catch {
    return send(res, 413, 'Payload too large', {
      'Content-Type': 'text/plain; charset=utf-8',
    });
  }

  const params = querystring.parse(body);
  const user = String(params.username || '');
  const pass = String(params.password || '');
  const okUser = secureEqual(user, ADMIN_USER);
  const okPass = secureEqual(pass, ADMIN_PASSWORD);

  if (okUser && okPass) {
    loginLog.delete(ip);
    // Opportunistic cleanup of expired sessions.
    if (sessions.size > 500) {
      const now = Date.now();
      for (const [t, exp] of sessions) if (exp < now) sessions.delete(t);
    }
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, Date.now() + SESSION_TTL_MS);
    return redirect(res, '/', { 'Set-Cookie': sessionCookie(token, req) });
  }

  return redirect(res, '/login?error=1');
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const pathname = url.pathname;

    if (req.method === 'POST' && pathname === '/login') {
      return await handleLogin(req, res);
    }

    if (req.method === 'GET' && pathname === '/logout') {
      const token = getSessionToken(req);
      if (token) sessions.delete(token);
      return redirect(res, '/login', {
        'Set-Cookie':
          'session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0',
      });
    }

    if (req.method === 'GET' && pathname === '/login') {
      if (getSessionToken(req)) return redirect(res, '/');
      const file = path.join(PUBLIC_DIR, 'login.html');
      const html = await fs.promises.readFile(file, 'utf8');
      return send(res, 200, html, {
        'Content-Type': MIME['.html'],
        'Cache-Control': 'no-store',
      });
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return send(res, 405, 'Method Not Allowed', {
        'Content-Type': 'text/plain; charset=utf-8',
        Allow: 'GET, HEAD',
      });
    }

    // Everything below is behind the login wall.
    const token = getSessionToken(req);
    if (!token) return redirect(res, '/login');

    if (PUBLIC_PATHS.has(pathname)) return redirect(res, '/');

    serveStatic(req, res, pathname);
  } catch (err) {
    console.error('[server] error:', err);
    if (!res.headersSent) {
      send(res, 500, 'Internal Server Error', {
        'Content-Type': 'text/plain; charset=utf-8',
      });
    } else {
      res.end();
    }
  }
});

server.listen(PORT, '0.0.0.0', () => {
  console.log('[server] Zoha Law Associates is running');
  console.log('[server] listening on 0.0.0.0:' + PORT);
  console.log('[server] login wall active — admin credentials required');
});
