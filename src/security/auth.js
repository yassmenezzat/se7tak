// =============================================================
//  SECURITY CONTROL: Authentication & Authorization (RBAC)
//  - requireAuth : only logged-in users (otherwise redirect to /login)
//  - requireRole : role-based access control (e.g. only 'admin')
//  - loadUser    : re-reads the user from the DB on every request so a
//                  deleted user / changed role takes effect immediately
//  - absolute session timeout (8h) on top of the 30 min idle timeout
// =============================================================
const db = require('../db');
const { securityLog } = require('./logger');

const ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000;

function loadUser(req, res, next) {
  res.locals.currentUser = null;
  const s = req.session.user;
  if (!s) return next();

  if (Date.now() - (req.session.loginAt || 0) > ABSOLUTE_TIMEOUT_MS) {
    securityLog('SESSION_EXPIRED_ABSOLUTE', req, { userId: s.id });
    return req.session.destroy(() => res.redirect('/login?expired=1'));
  }
  const user = db.get('SELECT id,name,email,role,avatar,calorie_goal FROM users WHERE id = ?', [s.id]);
  if (!user) {
    return req.session.destroy(() => res.redirect('/login'));
  }
  req.user = user;
  req.session.user.role = user.role;
  res.locals.currentUser = user;
  next();
}

function requireAuth(req, res, next) {
  if (req.user) return next();
  if (req.method === 'GET') req.session.returnTo = req.originalUrl;
  securityLog('AUTH_REQUIRED', req, {}, 'INFO');
  return res.redirect('/login');
}

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user) return requireAuth(req, res, next);
    if (roles.includes(req.user.role)) return next();
    securityLog('ACCESS_DENIED_ROLE', req, { required: roles.join(','), actual: req.user.role }, 'WARN');
    const err = new Error('You do not have permission to access this page.');
    err.status = 403; err.expose = true;
    next(err);
  };
}

module.exports = { loadUser, requireAuth, requireRole };
