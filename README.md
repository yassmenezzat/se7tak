# Se7Tak — Healthy Food Delivery & Calorie Tracker

Security in Software Engineering project. A Node.js web app built from the Se7Tak Figma design,
with the extra security controls and the test suite asked for in the "Next Submission".

---

## ▶️ التشغيل على VS Code (Run it)

1. Install **Node.js LTS** (v18 or newer) from https://nodejs.org. Check it with `node -v`.
2. Unzip the project → open the `se7tak` folder in VS Code (**File → Open Folder**).
3. Open the terminal (**Terminal → New Terminal**) and run:

```bash
npm install
npm start
```

4. Open **http://localhost:3000** in your browser. To see the mobile design, press F12 and turn on the phone view (Ctrl+Shift+M).

Optional: copy `.env.example` to `.env` and put a long random `SESSION_SECRET` in it.
Without one, the app still runs but uses a random secret on every start.

### Demo accounts

| Role | Email | Password |
|---|---|---|
| Admin | admin@se7tak.com | Admin@Se7tak2026 |
| Customer | adam.sehtak@email.com | Adam@Se7tak2026 |
| Customer | sara@email.com | Sara@Se7tak2026 |

### Useful commands

| Command | What it does |
|---|---|
| `npm start` | Run the website |
| `npm run test:security` | Run the 63 automated security tests (the server must be running in another terminal) |
| `npm run reset-db` | Delete the database so it is re-created with demo data on the next start |

> Restart the server (Ctrl+C, then `npm start`) before running `npm run test:security` a second time.
> The last test triggers the login rate limit, which blocks logins from your IP for 15 minutes.

---

## Screens (from the Figma design)

Splash → Login / Sign up / Forgot password → Home (search, categories, recommended) → Category (restaurants) →
Restaurant (offers + menu) → Dish details (nutrition, special request, quantity) → Cart (voucher, summary) →
Checkout (map, payment) → Order status (rate / order again) → Your orders → Calorie tracker → Profile.
There is also an **Admin panel** (`/admin`) with users, dishes (with image upload) and live security logs.

Voucher codes to try: `SE7TAK20`, `HEALTHY10`.

## Project structure

```
server.js                 app setup: headers, session cookie, CSRF, error handling
src/db.js                 SQLite database (parameterized queries only) + demo data
src/security/
  auth.js                 authentication + RBAC (requireAuth / requireRole)
  csrf.js                 CSRF protection (synchronizer token)
  rateLimit.js            rate limiting (account lockout logic is in routes/auth.js)
  password.js             password policy + bcrypt hashing
  upload.js               secure file upload
  logger.js               security logging & monitoring
  headers.js              secure HTTP headers (helmet + CSP)
  validators.js           server-side input validation
src/routes/               auth.js, main.js (customer), admin.js
views/                    EJS templates (auto HTML-escaping -> XSS protection)
public/                   CSS, JS, images
tests/security-tests.js   automated security test suite
logs/security.log         security log (created at runtime)
```

See **SECURITY.md** for the full list of security controls and the testing guide (OWASP ZAP / Burp Suite).
