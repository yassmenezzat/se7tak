// =============================================================
//  SECURITY CONTROL: Secure HTTP Headers (helmet + extras)
//  - Content-Security-Policy: only our own scripts/styles; no inline JS,
//    no eval, no plugins, no framing  -> strong XSS mitigation
//  - X-Frame-Options DENY + frame-ancestors 'none' -> clickjacking
//  - X-Content-Type-Options nosniff -> MIME sniffing
//  - Strict-Transport-Security -> force HTTPS (when served over HTTPS)
//  - Referrer-Policy, Cross-Origin-*-Policy, Permissions-Policy
//  - X-Powered-By removed (no technology fingerprinting)
//  - Cache-Control: no-store on authenticated pages
// =============================================================
const helmet = require('helmet');

function securityHeaders(isProd) {
  const h = helmet({
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", 'https://fonts.googleapis.com'],
        fontSrc: ["'self'", 'https://fonts.gstatic.com'],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        ...(isProd ? { upgradeInsecureRequests: [] } : {}),
      },
    },
    frameguard: { action: 'deny' },
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
    strictTransportSecurity: { maxAge: 31536000, includeSubDomains: true },
    crossOriginEmbedderPolicy: false,
  });
  return [
    h,
    (req, res, next) => {
      res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(self), payment=()');
      next();
    },
  ];
}

function noCache(req, res, next) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  next();
}

module.exports = { securityHeaders, noCache };
