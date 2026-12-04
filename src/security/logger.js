// =============================================================
//  SECURITY CONTROL: Security Logging & Monitoring
//  - Every security-relevant event is written as one JSON line to
//    logs/security.log (login success/failure, lockout, CSRF failure,
//    access denied, upload rejected, password reset, admin actions...)
//  - Values are sanitised (CR/LF removed, length-capped) to prevent
//    log-injection / log-forging.
//  - Passwords, tokens and session ids are NEVER logged.
//  - Admins can monitor the log live from /admin/logs
// =============================================================
const fs = require('fs');
const path = require('path');

const LOG_DIR = path.join(__dirname, '..', '..', 'logs');
const LOG_FILE = path.join(LOG_DIR, 'security.log');
fs.mkdirSync(LOG_DIR, { recursive: true });

function sanitize(value) {
  if (value === null || value === undefined) return value;
  if (typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (/pass|token|secret|sid|cookie/i.test(k)) continue; // never log secrets
      out[k] = sanitize(v);
    }
    return out;
  }
  return String(value).replace(/[\r\n\t]/g, ' ').slice(0, 300);
}

function securityLog(event, req, details = {}, level = 'INFO') {
  const entry = {
    time: new Date().toISOString(),
    level,
    event,
    ip: req ? req.ip : undefined,
    method: req ? req.method : undefined,
    path: req ? sanitize(req.originalUrl) : undefined,
    userId: req && req.session && req.session.user ? req.session.user.id : null,
    userAgent: req ? sanitize(req.get('user-agent')) : undefined,
    details: sanitize(details),
  };
  fs.appendFile(LOG_FILE, JSON.stringify(entry) + '\n', () => {});
  if (level !== 'INFO') console.log(`[security][${level}] ${event}`, JSON.stringify(entry.details));
}

function readLogs(limit = 200) {
  if (!fs.existsSync(LOG_FILE)) return [];
  const lines = fs.readFileSync(LOG_FILE, 'utf8').trim().split('\n').filter(Boolean);
  return lines.slice(-limit).reverse().map((l) => {
    try { return JSON.parse(l); } catch { return null; }
  }).filter(Boolean);
}

module.exports = { securityLog, readLogs, LOG_FILE };
