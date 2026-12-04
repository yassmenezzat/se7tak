// =============================================================
//  SECURITY CONTROL: Password Policy Enforcement + secure hashing
//  Policy (enforced on the SERVER, the client meter is only UX):
//   - 8..64 characters
//   - at least 1 uppercase, 1 lowercase, 1 digit, 1 special character
//   - no spaces
//   - must not contain the user's name or the part of the email before @
//   - must not be a commonly used password
//  Hashing: bcrypt with cost factor 12 (salted, slow -> brute-force resistant)
// =============================================================
const bcrypt = require('bcryptjs');

const COMMON = new Set([
  'password', 'password1', 'password123', '12345678', '123456789', '1234567890', 'qwerty123',
  'iloveyou', 'admin123', 'welcome1', 'p@ssw0rd', 'passw0rd', 'abc12345', 'letmein1', 'qwertyuiop',
  'password@123', 'admin@123', 'p@ssword1', 'welcome@123', 'qwerty@123',
]);

function validatePassword(password, { name = '', email = '' } = {}) {
  const errors = [];
  const pw = String(password || '');
  if (pw.length < 8) errors.push('at least 8 characters');
  if (pw.length > 64) errors.push('at most 64 characters');
  if (!/[A-Z]/.test(pw)) errors.push('one uppercase letter');
  if (!/[a-z]/.test(pw)) errors.push('one lowercase letter');
  if (!/[0-9]/.test(pw)) errors.push('one number');
  if (!/[^A-Za-z0-9]/.test(pw)) errors.push('one special character');
  if (/\s/.test(pw)) errors.push('no spaces');
  const lower = pw.toLowerCase();
  const local = String(email).split('@')[0].toLowerCase();
  if ((name && name.length >= 3 && lower.includes(name.toLowerCase())) || (local.length >= 3 && lower.includes(local))) {
    errors.push('must not contain your name or email');
  }
  if (COMMON.has(lower)) errors.push('must not be a common password');
  return errors;
}

const hash = (pw) => bcrypt.hash(pw, 12);
const verify = (pw, h) => bcrypt.compare(String(pw || ''), h);
// Dummy hash used when the email does not exist, so response time is the same
// (prevents user enumeration through timing)
const DUMMY_HASH = bcrypt.hashSync('dummy-password-for-timing', 12);

module.exports = { validatePassword, hash, verify, DUMMY_HASH };
