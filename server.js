// =============================================================
//  Se7tak — main server
//  Run:  npm install   then   npm start   ->  http://localhost:3000
// =============================================================
require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');

const db = require('./src/db');
const { securityHeaders, noCache } = require('./src/security/headers');
const { csrfProtection } = require('./src/security/csrf');
const { globalLimiter } = require('./src/security/rateLimit');
const { loadUser } = require('./src/security/auth');
const { securityLog } = require('./src/security/logger');
const icons = require('./src/icons');

const isProd = process.env.NODE_ENV === 'production';
const PORT = parseInt(process.env.PORT || '3000', 10);

let SESSION_SECRET = process.env.SESSION_SECRET;
if (!SESSION_SECRET || SESSION_SECRET.length < 32) {
  if (isProd) throw new Error('SESSION_SECRET (>= 32 chars) is required in production');
  SESSION_SECRET = crypto.randomBytes(48).toString('hex');
  console.warn('[warn] SESSION_SECRET not set in .env — using a random one (sessions reset on restart).');
}

const app = express();
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.disable('x-powered-by');                    // no technology fingerprinting
if (isProd) app.set('trust proxy', 1);

// ---------- Secure HTTP headers ----------
app.use(securityHeaders(isProd));
// defaults so error pages can always render
app.use((req, res, next) => {
  Object.assign(res.locals, { icon: icons, flash: null, csrfToken: '', currentUser: null, path: req.path });
  next();
});

// ---------- Static files ----------
app.use(express.static(path.join(__dirname, 'public'), { index: false, maxAge: '1h' }));
app.use('/uploads', express.static(path.join(__dirname, 'uploads'), {
  index: false, dotfiles: 'deny',
  setHeaders(res) {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "default-src 'none'; img-src 'self'; sandbox");
  },
}));

// ---------- Global rate limit ----------
app.use(globalLimiter);

// ---------- Body parsing (with size limits) ----------
app.use(express.urlencoded({ extended: false, limit: '20kb', parameterLimit: 50 }));
app.use(express.json({ limit: '20kb' }));

// ---------- Secure session cookie ----------
app.use(session({
  name: 'se7tak.sid',              // custom name (not the default "connect.sid")
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  rolling: true,                   // idle timeout is refreshed on activity
  cookie: {
    httpOnly: true,                // JavaScript cannot read the cookie (XSS)
    secure: isProd,                // only sent over HTTPS in production
    sameSite: 'strict',            // not sent on cross-site requests (CSRF)
    maxAge: 30 * 60 * 1000,        // 30 minutes idle timeout
    path: '/',
  },
}));

// ---------- Flash messages + helpers ----------
app.use((req, res, next) => {
  res.locals.flash = req.session.flash || null;
  delete req.session.flash;
  req.flash = (type, message) => { req.session.flash = { type, message }; };
  res.locals.icon = icons;
  res.locals.path = req.path;
  res.locals.fmt = (n) => Number(n).toLocaleString('en-US', { maximumFractionDigits: 2 });
  res.locals.money = (n) => Number(n).toFixed(2);
  res.locals.fmtDate = (s) => {
    const d = new Date(String(s).replace(' ', 'T'));
    if (isNaN(d)) return s;
    const m = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][d.getMonth()];
    return `${String(d.getDate()).padStart(2, '0')} ${m} ${d.getFullYear()}, ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  };
  res.locals.fmtTime = (s) => {
    const d = new Date(String(s).replace(' ', 'T'));
    if (isNaN(d)) return '';
    let h = d.getHours(); const ap = h >= 12 ? 'PM' : 'AM'; h = h % 12 || 12;
    return `${h}:${String(d.getMinutes()).padStart(2, '0')} ${ap}`;
  };
  next();
});

app.use(loadUser);
app.use(csrfProtection);
app.use(noCache);

// ---------- Routes ----------
app.use('/', require('./src/routes/auth'));
app.use('/', require('./src/routes/main'));
app.use('/admin', require('./src/routes/admin'));

// ---------- 404 ----------
app.use((req, res) => {
  res.status(404).render('error', { title: 'Not found', status: 404, message: "The page you're looking for doesn't exist.", ref: null });
});

// =============================================================
//  SECURITY CONTROL: Secure Error Handling
//  - Users never see stack traces, SQL errors or file paths.
//  - Each server error gets a random reference id; the full error is
//    logged on the server with that id for the developers.
// =============================================================
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  const ref = crypto.randomBytes(4).toString('hex').toUpperCase();
  if (status >= 500) {
    console.error(`[error ${ref}]`, err);
    securityLog('SERVER_ERROR', req, { ref, message: err.message }, 'ERROR');
  }
  let message = 'Something went wrong on our side. Please try again later.';
  if (err.code === 'EBADCSRFTOKEN') message = 'Your form has expired or is invalid. Please go back, refresh the page and try again.';
  else if (status === 403) message = err.expose ? err.message : 'You do not have permission to do that.';
  else if (status === 400 && err.expose) message = err.message;
  else if (status === 413) message = 'The request is too large.';
  else if (status < 500) message = 'The request could not be processed.';
  res.status(status).render('error', { title: 'Error', status, message, ref: status >= 500 ? ref : null });
});

db.init().then(() => {
  app.listen(PORT, () => {
    console.log(`\n  Se7tak is running ->  http://localhost:${PORT}\n`);
    console.log('  Demo accounts:');
    console.log('    admin : admin@se7tak.com      / Admin@Se7tak2026');
    console.log('    user  : adam.sehtak@email.com / Adam@Se7tak2026');
    console.log('    user  : sara@email.com        / Sara@Se7tak2026\n');
  });
}).catch((e) => { console.error('Failed to start', e); process.exit(1); });

process.on('SIGINT', () => { db.flush(); process.exit(0); });
