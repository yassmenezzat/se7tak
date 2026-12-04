// =============================================================
//  SECURITY CONTROL: Rate Limiting + Account Lockout
//  Layer 1 (per IP)      : max 20 FAILED logins / 15 min -> HTTP 429
//  Layer 2 (per account) : 5 wrong passwords -> account locked 15 min
//                          (implemented in routes/auth.js using
//                           users.failed_attempts / users.lock_until)
//  Also: general limiter for the whole site and stricter limiters
//  for signup and forgot-password.
// =============================================================
const rateLimit = require('express-rate-limit');
const { securityLog } = require('./logger');

function make(windowMin, max, name, message, extra = {}) {
  return rateLimit({
    ...extra,
    windowMs: windowMin * 60 * 1000,
    limit: max,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    handler(req, res) {
      securityLog('RATE_LIMIT_EXCEEDED', req, { limiter: name }, 'WARN');
      res.status(429).render('error', {
        title: 'Too many requests', status: 429,
        message: message || 'Too many requests. Please wait a few minutes and try again.', ref: null,
      });
    },
  });
}

module.exports = {
  globalLimiter: make(15, 600, 'global'),
  // only FAILED logins count towards the limit (a user who logs in correctly is not punished)
  loginLimiter: make(15, 20, 'login', 'Too many login attempts from this device. Please try again in 15 minutes.', { skipSuccessfulRequests: true }),
  signupLimiter: make(60, 10, 'signup'),
  forgotLimiter: make(15, 5, 'forgot-password'),
  MAX_FAILED: 5,
  LOCK_MINUTES: 15,
};
