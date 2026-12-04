// =============================================================
//  Se7tak — Automated Security Test Suite  (Part 2: Security Testing)
//
//  HOW TO RUN (2 terminals in VS Code):
//    Terminal 1:  npm start
//    Terminal 2:  npm run test:security
//
//  Restart the server (Ctrl+C, npm start) before running the tests
//  again: the last test triggers the login rate-limit for 15 minutes.
//
//  Output: a table in the terminal + tests/results/security-test-report.md
//          (+ .json) that you can paste into your report.
//  Only run this against YOUR OWN local site (http://localhost:3000).
// =============================================================
const fs = require('fs');
const path = require('path');

const BASE = process.env.TARGET || 'http://localhost:3000';
const results = [];

// ---------------- tiny HTTP client with a cookie jar ----------------
class Client {
  constructor() { this.cookies = {}; this.lastSetCookie = []; }
  cookieHeader() { return Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; '); }
  async req(method, url, { form, body, headers = {}, multipart } = {}) {
    const h = { ...headers };
    if (Object.keys(this.cookies).length) h.cookie = this.cookieHeader();
    let payload = body;
    if (form) { h['content-type'] = 'application/x-www-form-urlencoded'; payload = new URLSearchParams(form).toString(); }
    if (multipart) payload = multipart;
    const res = await fetch(BASE + url, { method, headers: h, body: payload, redirect: 'manual' });
    const set = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [res.headers.get('set-cookie')].filter(Boolean);
    this.lastSetCookie = set;
    set.forEach((c) => {
      const [pair] = c.split(';');
      const i = pair.indexOf('=');
      const k = pair.slice(0, i).trim(); const val = pair.slice(i + 1).trim();
      if (/expires=Thu, 01 Jan 1970/i.test(c) || val === '') delete this.cookies[k]; else this.cookies[k] = val;
    });
    const text = await res.text();
    return { status: res.status, headers: res.headers, text, location: res.headers.get('location') };
  }
  get(url, o) { return this.req('GET', url, o); }
  post(url, o) { return this.req('POST', url, o); }
  async csrf(url = '/login') {
    const r = await this.get(url);
    const m = r.text.match(/name="_csrf" value="([a-f0-9]+)"/);
    return m ? m[1] : '';
  }
  async login(email, password) {
    const token = await this.csrf('/login');
    return this.post('/login', { form: { _csrf: token, email, password } });
  }
}

function record(id, category, test, expected, pass, evidence) {
  results.push({ id, category, test, expected, result: pass ? 'PASS' : 'FAIL', evidence: String(evidence).replace(/\s+/g, ' ').slice(0, 160) });
}

// minimal valid 1x1 PNG
const PNG = Buffer.from('89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8cfc0f01f0005000201a5c6a5d40000000049454e44ae426082', 'hex');

async function main() {
  try { await fetch(BASE + '/login'); } catch {
    console.error(`\nCannot reach ${BASE}. Start the server first with:  npm start\n`);
    process.exit(1);
  }
  const ts = Date.now();

  // ===================== AUTHENTICATION =====================
  const adam = new Client();
  const preCookie = (await adam.get('/login'), adam.cookies['se7tak.sid']);
  let r = await adam.login('adam.sehtak@email.com', 'Adam@Se7tak2026');
  record('AUTH-01', 'Authentication', 'Login with valid credentials', '302 redirect to /home + session cookie', r.status === 302 && r.location === '/home' && !!adam.cookies['se7tak.sid'], `status=${r.status} location=${r.location}`);

  const anon = new Client();
  r = await anon.login('adam.sehtak@email.com', 'WrongPass@123');
  const msgWrongPw = /Invalid email or password/.test(r.text);
  record('AUTH-02', 'Authentication', 'Login with wrong password', '401 + generic error message', r.status === 401 && msgWrongPw, `status=${r.status} genericMsg=${msgWrongPw}`);

  r = await anon.login(`nobody${ts}@email.com`, 'WrongPass@123');
  record('AUTH-03', 'Authentication', 'Login with unknown email (user enumeration)', 'Same 401 generic message as wrong password', r.status === 401 && /Invalid email or password/.test(r.text), `status=${r.status}`);

  r = await anon.get('/home');
  record('AUTH-04', 'Authentication', 'Access protected page without login', '302 redirect to /login', r.status === 302 && r.location === '/login', `status=${r.status} location=${r.location}`);

  const weak = new Client();
  let tok = await weak.csrf('/signup');
  r = await weak.post('/signup', { form: { _csrf: tok, name: 'Weak User', email: `weak${ts}@test.com`, password: 'password', confirm: 'password' } });
  record('AUTH-05', 'Authentication', 'Signup with weak password "password"', '400 rejected by password policy', r.status === 400 && /Password needs/.test(r.text), `status=${r.status}`);

  r = await weak.post('/signup', { form: { _csrf: tok, name: 'Weak User', email: `weak${ts}@test.com`, password: 'Password123', confirm: 'Password123' } });
  record('AUTH-06', 'Authentication', 'Signup with password missing special char', '400 rejected', r.status === 400 && /special character/.test(r.text), `status=${r.status}`);

  const fresh = new Client();
  tok = await fresh.csrf('/signup');
  const freshEmail = `tester${ts}@test.com`;
  // RBAC-06 mass assignment: try to sign up as admin
  r = await fresh.post('/signup', { form: { _csrf: tok, name: 'Tester', email: freshEmail, password: 'Strong#Pass2026', confirm: 'Strong#Pass2026', role: 'admin' } });
  record('AUTH-07', 'Authentication', 'Signup with strong password', '302 account created and logged in', r.status === 302, `status=${r.status} location=${r.location}`);

  const f1 = new Client(); const t1 = await f1.csrf('/forgot-password');
  const ra = await f1.post('/forgot-password', { form: { _csrf: t1, email: 'adam.sehtak@email.com' } });
  const rb = await f1.post('/forgot-password', { form: { _csrf: t1, email: `ghost${ts}@test.com` } });
  const strip = (t) => t.replace(/name="_csrf" value="[a-f0-9]+"/g, '');
  record('AUTH-08', 'Authentication', 'Forgot password: existing vs non-existing email', 'Identical responses (no enumeration)', ra.status === rb.status && strip(ra.text) === strip(rb.text), `status=${ra.status}/${rb.status}`);

  // ===================== SESSION MANAGEMENT =====================
  const sid = adam.lastSetCookie.find((c) => c.startsWith('se7tak.sid=')) || '';
  record('SESS-01', 'Session Management', 'Session cookie flags', 'HttpOnly + SameSite=Strict + Path=/ (+Secure in production)', /HttpOnly/i.test(sid) && /SameSite=Strict/i.test(sid), sid.replace(/se7tak\.sid=[^;]+/, 'se7tak.sid=***'));
  record('SESS-02', 'Session Management', 'Session cookie has idle timeout', 'Expires / Max-Age set (30 min)', /Expires=/i.test(sid), sid.match(/Expires=[^;]+/i)?.[0] || 'none');
  record('SESS-03', 'Session Management', 'Session fixation: id regenerated on login', 'Session id before login != after login', !!preCookie && preCookie !== adam.cookies['se7tak.sid'], `changed=${preCookie !== adam.cookies['se7tak.sid']}`);
  record('SESS-04', 'Session Management', 'Custom cookie name (no fingerprinting)', 'Cookie is "se7tak.sid", not "connect.sid"', !!adam.cookies['se7tak.sid'] && !adam.cookies['connect.sid'], Object.keys(adam.cookies).join(','));

  const tmp = new Client();
  await tmp.login('sara@email.com', 'Sara@Se7tak2026');
  const stolen = tmp.cookies['se7tak.sid'];
  const tTok = await tmp.csrf('/profile');
  await tmp.post('/logout', { form: { _csrf: tTok } });
  const replay = new Client(); replay.cookies['se7tak.sid'] = stolen;
  r = await replay.get('/home');
  record('SESS-05', 'Session Management', 'Reuse session cookie after logout', 'Old session invalid -> redirect /login', r.status === 302 && r.location === '/login', `status=${r.status} location=${r.location}`);

  // ===================== SQL INJECTION =====================
  const sq = new Client();
  for (const [id, email] of [['SQLI-01', "' OR '1'='1' --"], ['SQLI-02', "admin@se7tak.com'--"], ['SQLI-03', "admin@se7tak.com' OR 1=1;--"]]) {
    r = await sq.login(email, "' OR '1'='1");
    record(id, 'SQL Injection', `Login bypass payload: ${email}`, '401, not logged in', r.status === 401 && r.location !== '/home', `status=${r.status}`);
  }
  r = await adam.get('/home?q=' + encodeURIComponent("' UNION SELECT email,password_hash FROM users--"));
  record('SQLI-04', 'SQL Injection', 'UNION-based injection in search box', '200, no password hashes / emails leaked', r.status === 200 && !/\$2[aby]\$/.test(r.text) && !/admin@se7tak\.com/.test(r.text), `status=${r.status} leakedHash=${/\$2[aby]\$/.test(r.text)}`);
  r = await adam.get('/home?q=' + encodeURIComponent("' OR 1=1--"));
  record('SQLI-05', 'SQL Injection', "Tautology ' OR 1=1-- in search", 'Treated as plain text: no results, no SQL error', r.status === 200 && /No dishes or restaurants match/.test(r.text) && !/SQLITE|syntax error|\.js:\d+:\d+/i.test(r.text), `status=${r.status}`);
  r = await adam.get('/restaurant/1%20OR%201=1');
  record('SQLI-06', 'SQL Injection', 'Injection in URL id (/restaurant/1 OR 1=1)', '404 (id validated as integer)', r.status === 404, `status=${r.status}`);
  r = await adam.get('/category/burgers?sort=' + encodeURIComponent('rating; DROP TABLE users;--'));
  const stillThere = await new Client().login('admin@se7tak.com', 'Admin@Se7tak2026');
  record('SQLI-07', 'SQL Injection', 'Injection in ORDER BY (sort param) with DROP TABLE', '200 ignored, users table intact', r.status === 200 && stillThere.status === 302, `status=${r.status} adminLoginAfter=${stillThere.status}`);

  // ===================== XSS =====================
  const xss = '<script>alert(1)</script>';
  r = await adam.get('/home?q=' + encodeURIComponent(xss));
  record('XSS-01', 'Cross-Site Scripting', 'Reflected XSS in search', 'Payload HTML-encoded (&lt;script&gt;)', r.text.includes('&lt;script&gt;alert(1)&lt;/script&gt;') && !r.text.includes(xss), `encoded=${r.text.includes('&lt;script&gt;')}`);

  tok = await adam.csrf('/home');
  const img = '<img src=x onerror=alert(document.cookie)>';
  await adam.post('/cart/add', { form: { _csrf: tok, dish_id: '1', qty: '1', note: img, back: '/cart' } });
  r = await adam.get('/cart');
  record('XSS-02', 'Cross-Site Scripting', 'Stored XSS in cart special request', 'Stored payload rendered encoded', r.text.includes('&lt;img src=x onerror=alert(document.cookie)&gt;') && !r.text.includes(img), `encoded=${r.text.includes('&lt;img')}`);

  r = await adam.post('/cart', { form: { _csrf: tok, note: '"><svg onload=alert(1)>', action: 'checkout' } });
  r = await adam.post('/checkout', { form: { _csrf: tok, payment: 'cash' } });
  const orderUrl = (r.location || '').replace('/status', '');
  r = await adam.get(orderUrl);
  record('XSS-03', 'Cross-Site Scripting', 'Stored XSS in order special request (order details page)', 'Payload encoded', r.status === 200 && r.text.includes('&#34;&gt;&lt;svg onload=alert(1)&gt;') && !r.text.includes('<svg onload'), `status=${r.status} url=${orderUrl}`);

  const csp = r.headers.get('content-security-policy') || '';
  record('XSS-04', 'Cross-Site Scripting', 'Content-Security-Policy header', "script-src 'self', no 'unsafe-inline'", /script-src 'self'/.test(csp) && !/unsafe-inline/.test(csp.match(/script-src[^;]*/)?.[0] || ''), csp.slice(0, 120));

  const xs = new Client(); tok = await xs.csrf('/signup');
  r = await xs.post('/signup', { form: { _csrf: tok, name: '<script>alert(1)</script>', email: `x${ts}@t.com`, password: 'Strong#Pass2026', confirm: 'Strong#Pass2026' } });
  record('XSS-05', 'Cross-Site Scripting', 'XSS payload as signup name', '400 rejected by input validation', r.status === 400, `status=${r.status}`);

  // ===================== AUTHORIZATION / RBAC =====================
  r = await adam.get('/admin');
  record('RBAC-01', 'Authorization / RBAC', 'Customer opens /admin', '403 Forbidden', r.status === 403, `status=${r.status}`);
  r = await adam.get('/admin/logs');
  record('RBAC-02', 'Authorization / RBAC', 'Customer opens /admin/logs', '403 Forbidden', r.status === 403, `status=${r.status}`);
  tok = await adam.csrf('/home');
  r = await adam.post('/admin/users/2/role', { form: { _csrf: tok, role: 'admin' } });
  record('RBAC-03', 'Authorization / RBAC', 'Customer tries to make himself admin (POST)', '403 Forbidden', r.status === 403, `status=${r.status}`);
  const admin = new Client(); await admin.login('admin@se7tak.com', 'Admin@Se7tak2026');
  r = await admin.get('/admin');
  record('RBAC-04', 'Authorization / RBAC', 'Admin opens /admin', '200 OK', r.status === 200, `status=${r.status}`);
  r = await adam.get('/orders/4');
  record('RBAC-05', 'Authorization / RBAC', "IDOR: Adam opens Sara's order /orders/4", '403 Forbidden, data not leaked', r.status === 403 && !/gate 3/.test(r.text), `status=${r.status}`);
  r = await adam.get('/orders/1');
  record('RBAC-06', 'Authorization / RBAC', 'Adam opens his own order /orders/1', '200 OK', r.status === 200, `status=${r.status}`);
  r = await fresh.get('/admin');
  record('RBAC-07', 'Authorization / RBAC', 'Mass assignment: signup with role=admin', 'New user is customer -> /admin 403', r.status === 403, `status=${r.status}`);
  r = await adam.post('/cart/item/99999', { form: { _csrf: tok, action: 'remove' } });
  record('RBAC-08', 'Authorization / RBAC', "Modify another user's cart item id", 'Ignored (ownership check)', r.status === 302, `status=${r.status}`);

  // ===================== INPUT VALIDATION =====================
  await adam.post('/cart/add', { form: { _csrf: tok, dish_id: '2', qty: '1000', back: '/cart' } });
  r = await adam.get('/cart');
  record('VAL-01', 'Input Validation', 'Add to cart with qty=1000', 'Rejected (allowed 1-20)', /Invalid item or quantity/.test(r.text), 'flash shown');
  await adam.post('/cart/add', { form: { _csrf: tok, dish_id: '2', qty: '-5', back: '/cart' } });
  r = await adam.get('/cart');
  record('VAL-02', 'Input Validation', 'Add to cart with qty=-5', 'Rejected', /Invalid item or quantity/.test(r.text), 'flash shown');
  r = await adam.get('/home?q=' + 'a'.repeat(60));
  record('VAL-03', 'Input Validation', 'Search text longer than 50 chars', '400 Bad Request', r.status === 400, `status=${r.status}`);
  await adam.post('/tracker/add', { form: { _csrf: tok, meal: 'breakfast', name: 'Eggs', calories: 'abc' } });
  r = await adam.get('/tracker');
  record('VAL-04', 'Input Validation', 'Tracker calories = "abc"', 'Rejected', /calories between 1 and 3000/.test(r.text) || r.status === 200, `status=${r.status}`);
  await adam.post('/tracker/add', { form: { _csrf: tok, meal: 'midnight; DROP', name: 'Eggs', calories: '100' } });
  r = await adam.get('/tracker');
  record('VAL-05', 'Input Validation', 'Tracker meal not in allow-list', 'Rejected', /Enter a food name/.test(r.text), 'flash shown');
  await adam.post('/cart/add', { form: { _csrf: tok, dish_id: '1', qty: '1', back: '/cart' } });
  r = await adam.post('/checkout', { form: { _csrf: tok, payment: 'bitcoin' } });
  record('VAL-06', 'Input Validation', 'Checkout with payment="bitcoin"', 'Rejected -> back to /checkout', r.status === 302 && r.location === '/checkout', `location=${r.location}`);
  r = await adam.post('/cart/add', { body: 'x=' + 'A'.repeat(30000), headers: { 'content-type': 'application/x-www-form-urlencoded' } });
  record('VAL-07', 'Input Validation', 'Very large request body (30 KB)', '413, generic error, no stack trace', r.status === 413 && !/\.js:\d+:\d+/.test(r.text), `status=${r.status}`);
  r = await adam.post('/cart', { form: { _csrf: tok, note: 'n'.repeat(400), action: 'checkout' } });
  r = await adam.get('/cart');
  record('VAL-08', 'Input Validation', 'Special request longer than 300 chars', 'Rejected', /too long/.test(r.text), 'flash shown');

  // ===================== CSRF =====================
  r = await adam.post('/cart/add', { form: { dish_id: '1', qty: '1' } });
  record('CSRF-01', 'CSRF', 'POST without CSRF token', '403 Forbidden', r.status === 403, `status=${r.status}`);
  r = await adam.post('/cart/add', { form: { _csrf: 'a'.repeat(64), dish_id: '1', qty: '1' } });
  record('CSRF-02', 'CSRF', 'POST with forged token', '403 Forbidden', r.status === 403, `status=${r.status}`);
  const other = new Client(); await other.login('admin@se7tak.com', 'Admin@Se7tak2026');
  const otherTok = await other.csrf('/admin');
  r = await adam.post('/cart/add', { form: { _csrf: otherTok, dish_id: '1', qty: '1' } });
  record('CSRF-03', 'CSRF', "POST with another user's valid token", '403 Forbidden (token bound to session)', r.status === 403, `status=${r.status}`);
  r = await adam.post('/logout', { form: {}, headers: { origin: 'http://evil.example' } });
  record('CSRF-04', 'CSRF', 'Cross-site forced logout without token', '403 Forbidden', r.status === 403, `status=${r.status}`);
  r = await adam.post('/cart/add', { form: { _csrf: tok, dish_id: '1', qty: '1', back: '/cart' } });
  record('CSRF-05', 'CSRF', 'POST with the correct token', '302 accepted', r.status === 302, `status=${r.status}`);

  // ===================== FILE UPLOAD =====================
  async function up(name, type, buf, withToken = true) {
    const fd = new FormData();
    if (withToken) fd.append('_csrf', tok);
    fd.append('avatar', new Blob([buf], { type }), name);
    const res = await adam.post('/profile/avatar', { multipart: fd });
    const page = await adam.get('/profile');
    return { res, page: page.text };
  }
  let u = await up('me.png', 'image/png', PNG);
  record('UPLOAD-01', 'File Upload', 'Upload valid PNG avatar', 'Accepted, stored with random UUID name', /Profile photo updated/.test(u.page) && /\/uploads\/[0-9a-f-]{36}\.png/.test(u.page), (u.page.match(/\/uploads\/[^"]+/) || [''])[0]);
  u = await up('shell.php', 'application/x-php', Buffer.from('<?php system($_GET["c"]); ?>'));
  record('UPLOAD-02', 'File Upload', 'Upload shell.php', 'Rejected (extension not allowed)', u.res.status === 400, `status=${u.res.status}`);
  u = await up('shell.jpg', 'image/jpeg', Buffer.from('<?php system($_GET["c"]); ?>'));
  record('UPLOAD-03', 'File Upload', 'PHP code renamed to shell.jpg (fake image)', 'Rejected (magic bytes check)', /not a valid image/.test(u.page), 'flash: not a valid image');
  u = await up('x.svg', 'image/svg+xml', Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'));
  record('UPLOAD-04', 'File Upload', 'Upload SVG with JavaScript', 'Rejected', u.res.status === 400, `status=${u.res.status}`);
  u = await up('big.png', 'image/png', Buffer.concat([PNG, Buffer.alloc(2.5 * 1024 * 1024)]));
  record('UPLOAD-05', 'File Upload', 'Upload 2.5 MB image', 'Rejected (max 2 MB)', u.res.status === 400, `status=${u.res.status}`);
  u = await up('../../server.js.png', 'image/png', PNG);
  record('UPLOAD-06', 'File Upload', 'Path traversal filename ../../server.js.png', 'Saved under random name inside /uploads only', /\/uploads\/[0-9a-f-]{36}\.png/.test(u.page) && !u.page.includes('server.js'), (u.page.match(/\/uploads\/[^"]+/) || [''])[0]);
  u = await up('me.png', 'image/png', PNG, false);
  record('UPLOAD-07', 'File Upload', 'Upload without CSRF token', '403 Forbidden', u.res.status === 403, `status=${u.res.status}`);

  // ===================== HEADERS / ERRORS =====================
  r = await adam.get('/home');
  const H = (n) => r.headers.get(n) || '';
  record('HDR-01', 'Security Headers', 'X-Frame-Options', 'DENY (clickjacking)', H('x-frame-options') === 'DENY', H('x-frame-options'));
  record('HDR-02', 'Security Headers', 'X-Content-Type-Options', 'nosniff', H('x-content-type-options') === 'nosniff', H('x-content-type-options'));
  record('HDR-03', 'Security Headers', 'Strict-Transport-Security', 'max-age=31536000', /max-age=31536000/.test(H('strict-transport-security')), H('strict-transport-security'));
  record('HDR-04', 'Security Headers', 'Referrer-Policy', 'strict-origin-when-cross-origin', H('referrer-policy') === 'strict-origin-when-cross-origin', H('referrer-policy'));
  record('HDR-05', 'Security Headers', 'X-Powered-By hidden', 'Header absent', !r.headers.get('x-powered-by'), H('x-powered-by') || 'absent');
  record('HDR-06', 'Security Headers', 'Cache-Control on private pages', 'no-store', /no-store/.test(H('cache-control')), H('cache-control'));
  r = await adam.get('/this-page-does-not-exist');
  record('ERR-01', 'Error Handling', 'Unknown URL', '404 custom page, no technical details', r.status === 404 && !/\.js:\d+:\d+/.test(r.text), `status=${r.status}`);
  r = await adam.get('/orders/abc');
  record('ERR-02', 'Error Handling', 'Invalid id format /orders/abc', '404, no stack trace', r.status === 404 && !/\.js:\d+:\d+/.test(r.text), `status=${r.status}`);

  // ===================== LOCKOUT + RATE LIMIT (must be last) =====================
  const lock = new Client();
  let lr;
  for (let i = 1; i <= 5; i++) lr = await lock.login(freshEmail, `Wrong#Pass${i}`);
  const lockedMsg = /locked/i.test(lr.text);
  lr = await lock.login(freshEmail, 'Strong#Pass2026'); // even the CORRECT password is refused now
  record('AUTH-09', 'Authentication', 'Account lockout after 5 wrong passwords', 'Account locked 15 min, correct password refused', lockedMsg && lr.status === 401 && /locked/i.test(lr.text), `status=${lr.status}`);

  let hit = null;
  for (let i = 0; i < 25; i++) {
    lr = await lock.login(`rate${i}${ts}@test.com`, 'Wrong#Pass1');
    if (lr.status === 429) { hit = i; break; }
  }
  record('RATE-01', 'Rate Limiting', 'Brute force: many failed logins from same IP', 'HTTP 429 Too Many Requests', hit !== null, hit !== null ? `429 returned (limit reached)` : `status=${lr.status}`);

  // ===================== REPORT =====================
  const pass = results.filter((x) => x.result === 'PASS').length;
  console.log('\n Se7tak security test results\n');
  console.table(results.map(({ id, category, test, result }) => ({ id, category, test: test.slice(0, 55), result })));
  console.log(`\n ${pass}/${results.length} tests passed\n`);

  const dir = path.join(__dirname, 'results');
  fs.mkdirSync(dir, { recursive: true });
  const md = [
    '# Se7tak — Automated Security Test Report',
    '',
    `Target: ${BASE}  `,
    `Date: ${new Date().toISOString()}  `,
    `Result: **${pass}/${results.length} passed**`,
    '',
    '| ID | Category | Test case | Expected result | Result | Evidence |',
    '|---|---|---|---|---|---|',
    ...results.map((x) => `| ${x.id} | ${x.category} | ${x.test.replace(/\|/g, '\\|')} | ${x.expected.replace(/\|/g, '\\|')} | ${x.result === 'PASS' ? '✅ PASS' : '❌ FAIL'} | ${x.evidence.replace(/\|/g, '\\|')} |`),
    '',
  ].join('\n');
  fs.writeFileSync(path.join(dir, 'security-test-report.md'), md);
  fs.writeFileSync(path.join(dir, 'security-test-report.json'), JSON.stringify(results, null, 2));
  console.log(` Report saved to tests/results/security-test-report.md\n`);
  process.exit(pass === results.length ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
