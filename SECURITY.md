# Se7Tak — Security Implementation & Testing Guide

This document maps every requirement of the **Next Submission** to the code, and explains how to test it.

---

## Part 1 — Security controls implemented

The submission asks for at least **four** extra controls. **All eight** suggested controls are implemented, together with the core controls (authentication, RBAC, SQLi/XSS prevention, input validation).

| # | Control | Where in the code | How it works |
|---|---|---|---|
| 1 | **CSRF Protection** | `src/security/csrf.js`, every `<form>` in `views/` | Synchronizer token: a random 32-byte token is stored in the session and sent as a hidden `_csrf` field with every form. All POST requests without the correct token get **403** and are logged. Tokens are compared with `crypto.timingSafeEqual`. Defense in depth: the session cookie is `SameSite=Strict`. |
| 2 | **Login Rate Limiting / Account Lockout** | `src/security/rateLimit.js`, `src/routes/auth.js` | Per IP: max 20 failed logins per 15 min, then **HTTP 429**. Per account: 5 wrong passwords lock the account for 15 min (`users.failed_attempts`, `users.lock_until`); while locked, even the correct password is refused. Admins can unlock accounts from `/admin/users`. Signup and forgot-password have their own limiters. |
| 3 | **Secure File Upload** | `src/security/upload.js` (profile photo + admin dish image) | Max 2 MB and 1 file per request. Extension **and** MIME type must be on an allow-list (jpg/jpeg/png/webp). The **magic bytes** of the content must be a real image, so `shell.php` renamed to `.jpg` is rejected. SVG/HTML are not allowed. The original filename is discarded and the file is saved as a random UUID, which prevents path traversal and overwriting. Uploads are served with `nosniff` and a sandboxed CSP. The upload form is CSRF-protected too. |
| 4 | **Security Logging & Monitoring** | `src/security/logger.js`, admin page `/admin/logs` and the dashboard | JSON-lines log in `logs/security.log` recording login success/failure, lockouts, rate-limit hits, CSRF failures, RBAC/IDOR denials, rejected uploads, password resets, admin actions and server errors. Log injection is prevented (CR/LF stripped) and passwords/tokens are never logged. Admins see counts and the latest alerts live. |
| 5 | **Secure HTTP Headers** | `src/security/headers.js` (helmet) | `Content-Security-Policy` (scripts only from `'self'`, no inline JS, no `eval`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-*` headers, `X-Powered-By` removed, `Cache-Control: no-store` on private pages. |
| 6 | **Secure Cookie Configuration** | `server.js` (`express-session`) | Cookie `se7tak.sid` (custom name) with `HttpOnly` (JS can't read it), `SameSite=Strict`, `Secure` in production (HTTPS), 30-minute idle timeout (rolling) plus an 8-hour absolute timeout. The session id is **regenerated on login** (session fixation) and **destroyed on logout**. |
| 7 | **Password Policy Enforcement** | `src/security/password.js`, signup/reset pages | 8–64 characters with upper case, lower case, a number and a special character; no spaces; must not contain the user's name or email; must not be a common password. Enforced **on the server** (the strength meter is only UX). Passwords are hashed with **bcrypt (cost 12)**. |
| 8 | **Secure Error Handling** | error handler at the end of `server.js`, `views/error.ejs` | Users never see stack traces, SQL errors or file paths. Each 500 error gets a random reference id that is logged server-side. There are custom 403/404/413/429 pages. |

### Core controls (the base five)

| Control | Implementation |
|---|---|
| **Authentication** | bcrypt hashes; generic error *"Invalid email or password"*; a dummy bcrypt check when the email doesn't exist (no timing-based user enumeration); forgot-password returns the same response for every email; reset tokens are random, stored **hashed** (SHA-256), single-use and expire after 15 min. |
| **Authorization / RBAC** | `requireAuth` and `requireRole('admin')` in `src/security/auth.js`. The role is re-read from the DB on every request. **IDOR protection**: orders, cart items and food-log entries are always checked against the logged-in user (`WHERE id = ? AND user_id = ?`). Signup ignores any `role` field (mass assignment). |
| **SQL Injection prevention** | Every query uses **parameterized statements** (`?` placeholders) in `src/db.js`. `ORDER BY` comes from a fixed allow-list. LIKE wildcards are escaped. |
| **XSS prevention** | EJS `<%= %>` HTML-encodes all output. The strict CSP blocks inline scripts. Client JS never uses `innerHTML` with user data. |
| **Input validation** | `src/security/validators.js`: allow-list validation of type, length and format for every field (ids, qty 1–20, emails, names, voucher codes, payment methods, meal types, calories, text lengths). Body size is limited to 20 KB. Prices and totals are always recalculated on the server. |

---

## Part 2 — Security test cases

Run them automatically:

```bash
# terminal 1
npm start
# terminal 2
npm run test:security
```

The report is saved to `tests/results/security-test-report.md`. Paste it into your report and take a screenshot of the terminal.

| Area | Test IDs | What is tested |
|---|---|---|
| SQL Injection | SQLI-01…07 | Login bypass `' OR '1'='1' --`, `admin'--`, UNION in search, tautology in search, injection in URL id, `DROP TABLE` in the sort parameter |
| XSS | XSS-01…05 | Reflected (search), stored (cart note, order special request), CSP header, script in the signup name |
| Authentication | AUTH-01…09 | Valid/invalid login, user enumeration, protected pages, weak passwords, forgot-password enumeration, account lockout |
| Authorization / RBAC | RBAC-01…08 | Customer → admin pages (403), privilege escalation POST, IDOR on another user's order, mass assignment `role=admin`, other user's cart item |
| Session Management | SESS-01…05 | Cookie flags, timeout, session fixation, cookie name, reuse after logout |
| Input Validation | VAL-01…08 | Out-of-range qty, too-long search, non-numeric calories, values outside the allow-list, 30 KB body, too-long text |
| CSRF | CSRF-01…05 | No token, forged token, another user's token, cross-site logout, valid token |
| File Upload | UPLOAD-01…07 | Valid PNG, `.php`, PHP disguised as `.jpg`, SVG with JS, 2.5 MB file, `../../` filename, no CSRF token |
| Headers / Errors / Rate limit | HDR-01…06, ERR-01…02, RATE-01 | All security headers, generic 404s, brute force → 429 |

### Manual tests for the live demo (Part 5)

1. **SQLi:** on the login page, type `' OR '1'='1' --` as the email → "Invalid email or password".
2. **XSS:** search for `<script>alert(1)</script>` → it appears as text; no alert pops up.
3. **Lockout:** enter a wrong password 5 times for `sara@email.com` → the account is locked. Then log in as admin → `/admin/users` → **Unlock**.
4. **RBAC:** as Adam, open `http://localhost:3000/admin` → 403.
5. **IDOR:** as Adam, open `http://localhost:3000/orders/4` (Sara's order) → 403. As admin, the same page works.
6. **CSRF:** open DevTools → Elements, delete the `_csrf` hidden input of any form, then submit → 403.
7. **Upload:** Profile → Change photo → pick a `.txt` or `.php` renamed to `.jpg` → rejected.
8. **Password policy:** Sign up with `password123` → rejected with the missing rules listed.
9. **Monitoring:** as admin, open `/admin/logs` → every attack above appears with time, IP and details.
10. **Forgot password:** submit your email. The reset link is printed in the VS Code terminal (it simulates an email).

---

## Part 3 — OWASP ZAP (or Burp Suite)

**OWASP ZAP (recommended, free):**

1. Install ZAP from https://www.zaproxy.org/download/ and start it.
2. With the site running, open **Automated Scan**, enter the URL `http://localhost:3000` → **Attack**.
3. For an authenticated scan: **Manual Explore** → launch a browser from ZAP → log in as Adam → browse all pages. Then right-click the site → **Attack → Active Scan**.
4. Export the report: **Report → Generate Report** (HTML/PDF), then take screenshots of the **Alerts** tab.

Expected ZAP findings and how to explain them:

| Possible alert | Explanation for the report |
|---|---|
| *Cookie without Secure flag* | Expected on `http://localhost`. `Secure` is turned on automatically with `NODE_ENV=production` behind HTTPS. |
| *Strict-Transport-Security* informational | HSTS only has an effect over HTTPS. |
| *CSP: style-src includes fonts.googleapis.com* | Only Google Fonts CSS is allowed; scripts are `'self'` only. |
| *Absence of Anti-CSRF Tokens* | May appear only for the **GET search forms**. Those are read-only and change nothing, so they need no token. Every POST form has `_csrf`. |
| *Application Error Disclosure* | Should not appear. Errors are generic. |

**Burp Suite Community:** set the browser proxy to `127.0.0.1:8080`, log in, send a request to **Repeater**, then change `_csrf`, `qty`, the order id and so on, and show the 403/rejections. **Intruder** on the login request shows the lockout and the 429 rate limit.

---

## Part 4 — Vulnerability assessment (template for the report)

Template table: list the vulnerability before the fix, its severity, the fix applied, and the retest result.

| Vulnerability (before) | Severity (CVSS-style) | Fix implemented | Retest |
|---|---|---|---|
| SQL injection in login/search | Critical | Parameterized queries | SQLI-01…07 PASS |
| Stored/reflected XSS | High | Output encoding + CSP | XSS-01…05 PASS |
| CSRF on state-changing forms | High | Synchronizer token + SameSite | CSRF-01…05 PASS |
| Brute-force login | High | Rate limit + account lockout | AUTH-09, RATE-01 PASS |
| IDOR on orders | High | Ownership checks | RBAC-05 PASS |
| Privilege escalation / mass assignment | High | `requireRole`, role ignored on signup | RBAC-01…07 PASS |
| Malicious file upload | High | Allow-list + magic bytes + random names | UPLOAD-01…07 PASS |
| Session fixation / hijacking | Medium | Regenerate id, HttpOnly, SameSite, timeouts | SESS-01…05 PASS |
| Weak passwords | Medium | Password policy + bcrypt | AUTH-05…07 PASS |
| Missing security headers / clickjacking | Medium | helmet + CSP + XFO | HDR-01…06 PASS |
| Information disclosure in errors | Low | Generic error pages | ERR-01…02 PASS |
| User enumeration | Low | Generic messages, dummy hash | AUTH-03, AUTH-08 PASS |
