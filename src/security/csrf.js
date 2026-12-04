// =============================================================
//  SECURITY CONTROL: CSRF Protection (Synchronizer Token Pattern)
//  - A random 32-byte token is stored in the user's session.
//  - Every HTML form includes it as a hidden field "_csrf".
//  - Every state-changing request (POST/PUT/PATCH/DELETE) must send
//    the same token, otherwise -> 403 + security log entry.
//  - Comparison uses crypto.timingSafeEqual (no timing leaks).
//  - Defence in depth: session cookie is also SameSite=Strict.
// =============================================================
const crypto = require('crypto');
const { securityLog } = require('./logger');

function getToken(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  return req.session.csrfToken;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function csrfProtection(req, res, next) {
  res.locals.csrfToken = getToken(req);
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();

  // Multipart forms are parsed later by multer -> token is checked after upload parsing
  if (req.is('multipart/form-data')) return next();

  const sent = (req.body && req.body._csrf) || req.get('x-csrf-token');
  if (!safeEqual(sent, req.session.csrfToken)) {
    securityLog('CSRF_TOKEN_INVALID', req, { sent: sent ? 'mismatch' : 'missing' }, 'WARN');
    const err = new Error('Invalid CSRF token');
    err.status = 403;
    err.code = 'EBADCSRFTOKEN';
    return next(err);
  }
  next();
}

// Used right after multer has parsed a multipart body
function verifyCsrfAfterUpload(req, res, next) {
  const sent = (req.body && req.body._csrf) || req.get('x-csrf-token');
  if (!safeEqual(sent, req.session.csrfToken)) {
    securityLog('CSRF_TOKEN_INVALID', req, { form: 'multipart' }, 'WARN');
    const err = new Error('Invalid CSRF token');
    err.status = 403;
    err.code = 'EBADCSRFTOKEN';
    return next(err);
  }
  next();
}

module.exports = { csrfProtection, verifyCsrfAfterUpload, getToken };
