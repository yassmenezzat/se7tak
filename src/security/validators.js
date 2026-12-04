// =============================================================
//  SECURITY CONTROL: Input Validation (server-side, allow-list based)
//  Every value coming from the client is validated for type, length
//  and format BEFORE it is used. Invalid input is rejected.
//  Output encoding (XSS prevention) is done by EJS <%= %> which
//  HTML-escapes everything automatically.
// =============================================================
const EMAIL_RE = /^[^\s@<>"'`]{1,64}@[^\s@<>"'`]{1,190}\.[A-Za-z]{2,24}$/;
const NAME_RE = /^[\p{L} .'-]{2,40}$/u;

const v = {
  email(value) {
    const s = String(value || '').trim().toLowerCase();
    return s.length <= 254 && EMAIL_RE.test(s) ? s : null;
  },
  name(value) {
    const s = String(value || '').trim();
    return NAME_RE.test(s) ? s : null;
  },
  id(value) {
    const s = String(value || '');
    if (!/^\d{1,9}$/.test(s)) return null;
    const n = parseInt(s, 10);
    return n > 0 ? n : null;
  },
  int(value, min, max) {
    const s = String(value ?? '').trim();
    if (!/^-?\d{1,7}$/.test(s)) return null;
    const n = parseInt(s, 10);
    return n >= min && n <= max ? n : null;
  },
  number(value, min, max) {
    const s = String(value ?? '').trim();
    if (!/^\d{1,6}(\.\d{1,2})?$/.test(s)) return null;
    const n = parseFloat(s);
    return n >= min && n <= max ? n : null;
  },
  text(value, max, { required = false } = {}) {
    const s = String(value ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim();
    if (required && !s) return null;
    return s.length <= max ? s : null;
  },
  search(value) {
    const s = String(value ?? '').trim();
    return s.length <= 50 ? s : null;
  },
  oneOf(value, list) {
    return list.includes(value) ? value : null;
  },
  voucher(value) {
    const s = String(value || '').trim().toUpperCase();
    return /^[A-Z0-9]{4,15}$/.test(s) ? s : null;
  },
  token(value) {
    const s = String(value || '');
    return /^[a-f0-9]{64}$/.test(s) ? s : null;
  },
};

module.exports = v;
