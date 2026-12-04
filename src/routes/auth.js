// =============================================================
//  Authentication routes: splash, login, signup, logout,
//  forgot / reset password
// =============================================================
const express = require('express');
const crypto = require('crypto');
const db = require('../db');
const v = require('../security/validators');
const pw = require('../security/password');
const { securityLog } = require('../security/logger');
const { loginLimiter, signupLimiter, forgotLimiter, MAX_FAILED, LOCK_MINUTES } = require('../security/rateLimit');
const { getToken } = require('../security/csrf');

const router = express.Router();
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

// Only allow local relative paths (prevents open-redirect attacks)
function safeReturn(url, fallback) {
  return typeof url === 'string' && url.startsWith('/') && !url.startsWith('//') && !url.includes('\\') ? url : fallback;
}

// Session fixation protection: create a NEW session id on login
function startSession(req, user, cb) {
  const returnTo = req.session.returnTo;
  req.session.regenerate((err) => {
    if (err) return cb(err);
    req.session.user = { id: user.id, role: user.role, name: user.name };
    req.session.loginAt = Date.now();
    getToken(req); // fresh CSRF token for the new session
    req.session.save((e) => cb(e, returnTo));
  });
}

// ---------- Splash ----------
router.get('/', (req, res) => {
  if (req.user) return res.redirect('/home');
  res.render('splash', { title: 'Se7Tak' });
});

// ---------- Login ----------
router.get('/login', (req, res) => {
  if (req.user) return res.redirect('/home');
  const info = req.query.expired ? 'Your session expired. Please log in again.' : null;
  res.render('login', { title: 'Member Login', error: null, info, email: '' });
});

router.post('/login', loginLimiter, async (req, res, next) => {
  try {
    const email = v.email(req.body.email);
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const fail = (msg = 'Invalid email or password.') =>
      res.status(401).render('login', { title: 'Member Login', error: msg, info: null, email: email || '' });

    if (!email || !password || password.length > 128) {
      securityLog('LOGIN_FAILED', req, { reason: 'invalid input format' }, 'WARN');
      return fail();
    }

    const user = db.get('SELECT * FROM users WHERE email = ?', [email]);
    const now = Date.now();

    if (user && user.lock_until > now) {
      const mins = Math.ceil((user.lock_until - now) / 60000);
      securityLog('LOGIN_BLOCKED_LOCKED', req, { email }, 'WARN');
      return fail(`Too many failed attempts. This account is locked for ${mins} more minute(s).`);
    }

    // Always run bcrypt (dummy hash if no user) -> same timing, no user enumeration
    const ok = await pw.verify(password, user ? user.password_hash : pw.DUMMY_HASH);

    if (!user || !ok) {
      if (user) {
        const attempts = user.failed_attempts + 1;
        if (attempts >= MAX_FAILED) {
          db.run('UPDATE users SET failed_attempts = 0, lock_until = ? WHERE id = ?', [now + LOCK_MINUTES * 60000, user.id]);
          securityLog('ACCOUNT_LOCKED', req, { email, attempts }, 'ALERT');
          return fail(`Too many failed attempts. This account is locked for ${LOCK_MINUTES} minutes.`);
        }
        db.run('UPDATE users SET failed_attempts = ? WHERE id = ?', [attempts, user.id]);
      }
      securityLog('LOGIN_FAILED', req, { email, reason: user ? 'wrong password' : 'unknown email' }, 'WARN');
      return fail();
    }

    db.run('UPDATE users SET failed_attempts = 0, lock_until = 0 WHERE id = ?', [user.id]);
    startSession(req, user, (err, returnTo) => {
      if (err) return next(err);
      securityLog('LOGIN_SUCCESS', req, { email, role: user.role });
      res.redirect(safeReturn(returnTo, user.role === 'admin' ? '/admin' : '/home'));
    });
  } catch (e) { next(e); }
});

// Social login buttons are part of the design only
router.get('/oauth/:provider', (req, res) => {
  req.flash('info', 'Social login is not enabled in this demo. Please use email and password.');
  res.redirect('/login');
});

// ---------- Signup ----------
router.get('/signup', (req, res) => {
  if (req.user) return res.redirect('/home');
  res.render('signup', { title: 'Sign Up', errors: [], form: {} });
});

router.post('/signup', signupLimiter, async (req, res, next) => {
  try {
    const name = v.name(req.body.name);
    const email = v.email(req.body.email);
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const confirm = typeof req.body.confirm === 'string' ? req.body.confirm : '';
    const errors = [];
    if (!name) errors.push('Name must be 2-40 letters (letters, spaces, . \' - only).');
    if (!email) errors.push('Please enter a valid email address.');
    const pwErrors = pw.validatePassword(password, { name: name || '', email: email || '' });
    if (pwErrors.length) errors.push('Password needs: ' + pwErrors.join(', ') + '.');
    if (password !== confirm) errors.push('Passwords do not match.');
    if (!errors.length && db.get('SELECT id FROM users WHERE email = ?', [email])) {
      errors.push('This email cannot be used. Try logging in or resetting your password.');
    }
    if (errors.length) {
      securityLog('SIGNUP_REJECTED', req, { email: email || 'invalid', count: errors.length });
      return res.status(400).render('signup', { title: 'Sign Up', errors, form: { name: req.body.name, email: req.body.email } });
    }
    const hash = await pw.hash(password);
    const id = db.run('INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)', [name, email, hash, 'customer']).lastInsertRowid;
    // Role is ALWAYS 'customer' on signup — a "role" field sent by the client is ignored (mass-assignment protection)
    securityLog('SIGNUP_SUCCESS', req, { email, userId: id });
    startSession(req, { id, role: 'customer', name }, (err) => {
      if (err) return next(err);
      res.redirect('/home');
    });
  } catch (e) { next(e); }
});

// ---------- Logout ----------
router.post('/logout', (req, res, next) => {
  securityLog('LOGOUT', req, {});
  req.session.destroy((err) => {
    if (err) return next(err);
    res.clearCookie('se7tak.sid', { path: '/', httpOnly: true, sameSite: 'strict' });
    res.redirect('/login');
  });
});

// ---------- Forgot password ----------
router.get('/forgot-password', (req, res) => {
  res.render('forgot', { title: 'Forgot Password', sent: false });
});

router.post('/forgot-password', forgotLimiter, (req, res) => {
  const email = v.email(req.body.email);
  if (email) {
    const user = db.get('SELECT id FROM users WHERE email = ?', [email]);
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      db.run('UPDATE password_resets SET used = 1 WHERE user_id = ?', [user.id]);
      db.run('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (?,?,?)', [user.id, sha256(token), Date.now() + 15 * 60000]);
      // In a real system this link is EMAILED. For the demo it is printed in the server terminal only.
      console.log(`\n[demo email] Password reset link for ${email}:\n  http://localhost:${process.env.PORT || 3000}/reset-password?token=${token}\n`);
      securityLog('PASSWORD_RESET_REQUESTED', req, { email });
    } else {
      securityLog('PASSWORD_RESET_UNKNOWN_EMAIL', req, { email });
    }
  }
  // Same response whether the email exists or not -> no user enumeration
  res.render('forgot', { title: 'Forgot Password', sent: true });
});

function findReset(token) {
  if (!token) return null;
  const row = db.get('SELECT * FROM password_resets WHERE token_hash = ? AND used = 0', [sha256(token)]);
  return row && row.expires_at > Date.now() ? row : null;
}

router.get('/reset-password', (req, res) => {
  const token = v.token(req.query.token);
  const valid = !!findReset(token);
  res.render('reset', { title: 'Reset Password', token: valid ? token : null, errors: [] });
});

router.post('/reset-password', forgotLimiter, async (req, res, next) => {
  try {
    const token = v.token(req.body.token);
    const reset = findReset(token);
    if (!reset) {
      securityLog('PASSWORD_RESET_INVALID_TOKEN', req, {}, 'WARN');
      return res.status(400).render('reset', { title: 'Reset Password', token: null, errors: [] });
    }
    const user = db.get('SELECT id,name,email FROM users WHERE id = ?', [reset.user_id]);
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const errors = pw.validatePassword(password, user).map((e) => 'Password needs: ' + e);
    if (password !== req.body.confirm) errors.push('Passwords do not match.');
    if (errors.length) return res.status(400).render('reset', { title: 'Reset Password', token, errors });

    db.run('UPDATE users SET password_hash = ?, failed_attempts = 0, lock_until = 0 WHERE id = ?', [await pw.hash(password), user.id]);
    db.run('UPDATE password_resets SET used = 1 WHERE user_id = ?', [user.id]);
    securityLog('PASSWORD_RESET_SUCCESS', req, { userId: user.id });
    req.flash('success', 'Password updated. You can now log in.');
    res.redirect('/login');
  } catch (e) { next(e); }
});

module.exports = router;
