// =============================================================
//  Admin panel — protected by RBAC: requireRole('admin')
//  Any non-admin request is rejected with 403 and logged.
// =============================================================
const express = require('express');
const db = require('../db');
const v = require('../security/validators');
const { requireRole } = require('../security/auth');
const { securityLog, readLogs } = require('../security/logger');
const upload = require('../security/upload');
const { verifyCsrfAfterUpload } = require('../security/csrf');

const router = express.Router();
router.use(requireRole('admin'));

router.get('/', (req, res) => {
  const stats = {
    users: db.get('SELECT COUNT(*) AS c FROM users').c,
    orders: db.get('SELECT COUNT(*) AS c FROM orders').c,
    revenue: db.get('SELECT COALESCE(SUM(total),0) AS s FROM orders').s,
    locked: db.get('SELECT COUNT(*) AS c FROM users WHERE lock_until > ?', [Date.now()]).c,
  };
  const logs = readLogs(500);
  const alerts = logs.filter((l) => l.level !== 'INFO').slice(0, 8);
  const counts = {};
  logs.forEach((l) => { counts[l.event] = (counts[l.event] || 0) + 1; });
  res.render('admin/dashboard', { title: 'Admin', stats, alerts, counts });
});

// ---------- Users ----------
router.get('/users', (req, res) => {
  const users = db.all('SELECT id,name,email,role,failed_attempts,lock_until,created_at FROM users ORDER BY id');
  res.render('admin/users', { title: 'Users', users, now: Date.now() });
});

router.post('/users/:id/unlock', (req, res) => {
  const id = v.id(req.params.id);
  if (id) db.run('UPDATE users SET failed_attempts = 0, lock_until = 0 WHERE id = ?', [id]);
  securityLog('ADMIN_UNLOCK_USER', req, { target: id });
  req.flash('success', 'Account unlocked.');
  res.redirect('/admin/users');
});

router.post('/users/:id/role', (req, res) => {
  const id = v.id(req.params.id);
  const role = v.oneOf(req.body.role, ['customer', 'admin']);
  if (!id || !role) { req.flash('error', 'Invalid request.'); return res.redirect('/admin/users'); }
  if (id === req.user.id) { req.flash('error', 'You cannot change your own role.'); return res.redirect('/admin/users'); }
  db.run('UPDATE users SET role = ? WHERE id = ?', [role, id]);
  securityLog('ADMIN_ROLE_CHANGED', req, { target: id, role }, 'WARN');
  req.flash('success', 'Role updated.');
  res.redirect('/admin/users');
});

// ---------- Security logs (monitoring) ----------
router.get('/logs', (req, res) => {
  const level = v.oneOf(req.query.level, ['INFO', 'WARN', 'ALERT', 'ERROR']);
  let logs = readLogs(400);
  if (level) logs = logs.filter((l) => l.level === level);
  res.render('admin/logs', { title: 'Security logs', logs, level });
});

// ---------- Dishes (with secure image upload) ----------
router.get('/dishes', (req, res) => {
  const dishes = db.all('SELECT d.*, r.name AS restaurant FROM dishes d JOIN restaurants r ON r.id = d.restaurant_id ORDER BY d.id DESC');
  const restaurants = db.all('SELECT id, name FROM restaurants ORDER BY name');
  res.render('admin/dishes', { title: 'Dishes', dishes, restaurants });
});

router.post('/dishes', upload.single('image'), verifyCsrfAfterUpload, (req, res, next) => {
  try {
    const restaurantId = v.id(req.body.restaurant_id);
    const name = v.text(req.body.name, 60, { required: true });
    const description = v.text(req.body.description, 300);
    const price = v.number(req.body.price, 1, 10000);
    const calories = v.int(req.body.calories, 0, 5000);
    const fat = v.int(req.body.fat || 0, 0, 500);
    const protein = v.int(req.body.protein || 0, 0, 500);
    if (!restaurantId || !db.get('SELECT id FROM restaurants WHERE id = ?', [restaurantId]) || !name || description === null || !price || calories === null || fat === null || protein === null) {
      req.flash('error', 'Please check the fields: name (max 60), price 1-10000, calories 0-5000.');
      return res.redirect('/admin/dishes');
    }
    const image = req.file ? upload.saveImage(req, req.file) : '/img/caesar-small.jpg';
    const id = db.run('INSERT INTO dishes (restaurant_id,name,description,price,calories,fat,protein,image) VALUES (?,?,?,?,?,?,?,?)',
      [restaurantId, name, description, price, calories, fat, protein, image]).lastInsertRowid;
    securityLog('ADMIN_DISH_CREATED', req, { dishId: id });
    req.flash('success', 'Dish added.');
    res.redirect('/admin/dishes');
  } catch (e) {
    if (e.status === 400) { req.flash('error', e.message); return res.redirect('/admin/dishes'); }
    next(e);
  }
});

router.post('/dishes/:id/delete', (req, res) => {
  const id = v.id(req.params.id);
  if (id) {
    db.run('DELETE FROM dishes WHERE id = ?', [id]);
    db.run('DELETE FROM cart_items WHERE dish_id = ?', [id]);
    db.run('DELETE FROM favorites WHERE dish_id = ?', [id]);
  }
  securityLog('ADMIN_DISH_DELETED', req, { dishId: id }, 'WARN');
  req.flash('success', 'Dish deleted.');
  res.redirect('/admin/dishes');
});

module.exports = router;
