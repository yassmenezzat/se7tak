// =============================================================
//  SECURITY CONTROL: Secure File Upload
//  1. Size limit 2 MB, 1 file per request (DoS protection)
//  2. Allow-list of extensions (.jpg .jpeg .png .webp) AND MIME types
//  3. Real content check: the file's MAGIC BYTES must match an image
//     signature -> a renamed shell.php -> shell.jpg is rejected
//  4. Original filename is discarded; file saved with a random UUID name
//     (no path traversal, no overwriting, no guessable names)
//  5. Stored in /uploads which is served with "nosniff" and a strict
//     Content-Type, never executed. SVG / HTML are NOT allowed (stored XSS).
// =============================================================
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { securityLog } = require('./logger');

const UPLOAD_DIR = path.join(__dirname, '..', '..', 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const ALLOWED = {
  '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp',
};

function detectType(buf) {
  if (buf.length > 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return { ext: '.jpg', mime: 'image/jpeg' };
  if (buf.length > 8 && buf.slice(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return { ext: '.png', mime: 'image/png' };
  if (buf.length > 12 && buf.slice(0, 4).toString() === 'RIFF' && buf.slice(8, 12).toString() === 'WEBP') return { ext: '.webp', mime: 'image/webp' };
  return null;
}

const uploader = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 2 * 1024 * 1024, files: 1, fields: 20 },
  fileFilter(req, file, cb) {
    const ext = path.extname(file.originalname || '').toLowerCase();
    if (!ALLOWED[ext] || ALLOWED[ext] !== file.mimetype) {
      securityLog('UPLOAD_REJECTED', req, { reason: 'extension/mime not allowed', name: file.originalname, mime: file.mimetype }, 'WARN');
      const err = new Error('Only JPG, PNG or WEBP images are allowed.');
      err.status = 400; err.expose = true;
      return cb(err);
    }
    cb(null, true);
  },
});

// Returns the public path of the saved file or throws
function saveImage(req, file) {
  if (!file) return null;
  const type = detectType(file.buffer);
  if (!type) {
    securityLog('UPLOAD_REJECTED', req, { reason: 'magic bytes do not match an image', name: file.originalname }, 'WARN');
    const err = new Error('The file content is not a valid image.');
    err.status = 400; err.expose = true;
    throw err;
  }
  const filename = crypto.randomUUID() + type.ext;
  fs.writeFileSync(path.join(UPLOAD_DIR, filename), file.buffer, { mode: 0o644 });
  securityLog('UPLOAD_ACCEPTED', req, { stored: filename, size: file.size });
  return '/uploads/' + filename;
}

// Wraps multer so its errors (size limit etc.) become friendly 400 errors
function single(field) {
  const mw = uploader.single(field);
  return (req, res, next) => mw(req, res, (err) => {
    if (err) {
      if (err instanceof multer.MulterError) {
        securityLog('UPLOAD_REJECTED', req, { reason: err.code }, 'WARN');
        err.message = err.code === 'LIMIT_FILE_SIZE' ? 'Image must be 2 MB or smaller.' : 'Upload rejected.';
        err.status = 400; err.expose = true;
      }
      return next(err);
    }
    next();
  });
}

module.exports = { single, saveImage, UPLOAD_DIR };
