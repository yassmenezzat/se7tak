// =============================================================
//  Customer routes: home, categories, restaurants, dishes, cart,
//  checkout, orders, calorie tracker, profile
//  All routes require login. Every DB query is parameterized.
//  Every object accessed by id is checked for OWNERSHIP (anti-IDOR).
// =============================================================
const express = require('express');
const db = require('../db');
const v = require('../security/validators');
const { requireAuth } = require('../security/auth');
const { securityLog } = require('../security/logger');
const upload = require('../security/upload');
const { verifyCsrfAfterUpload } = require('../security/csrf');

const router = express.Router();
const DELIVERY_FEE = 20;

const CATEGORIES = [
  { key: 'pasta', label: 'pasta', icon: 'fork', title: 'Pasta', sub: 'Fresh Italian plates near you' },
  { key: 'healthy', label: 'Healthy', icon: 'leaf', title: 'Healthy', sub: 'Light meals that fit your goals' },
  { key: 'seafood', label: 'Sea food', icon: 'fish', title: 'Sea food', sub: 'Fresh from the sea' },
  { key: 'burgers', label: 'Burgers', icon: 'burger', title: 'Burgers', sub: 'Discover the best patties in your area' },
  { key: 'salad', label: 'Salad', icon: 'salad', title: 'Salad', sub: 'Crisp, green and delicious' },
];
const MEALS = [
  { key: 'breakfast', label: 'Breakfast', rec: 650, image: '/img/smoothie.jpg' },
  { key: 'lunch', label: 'Lunch', rec: 700, image: '/img/caesar.jpg' },
  { key: 'dinner', label: 'Dinner', rec: 800, image: '/img/pasta.jpg' },
  { key: 'snacks', label: 'Snacks', rec: 410, image: '/img/wings.jpg' },
];
const PAYMENTS = { cash: 'Cash', ap: 'A.P', visa: 'Visa' };

router.use(requireAuth);

function safeBack(url, fallback = '/home') {
  return typeof url === 'string' && url.startsWith('/') && !url.startsWith('//') && !url.includes('\\') ? url : fallback;
}
function notFound(next) {
  const e = new Error('Not found'); e.status = 404; next(e);
}
function today() {
  const d = new Date();
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}
function favSet(userId) {
  return new Set(db.all('SELECT dish_id FROM favorites WHERE user_id = ?', [userId]).map((r) => r.dish_id));
}
function cartSummary(req) {
  const items = db.all(
    `SELECT c.id, c.qty, c.note, d.id AS dish_id, d.name, d.price, d.image, d.calories, d.restaurant_id
       FROM cart_items c JOIN dishes d ON d.id = c.dish_id WHERE c.user_id = ? ORDER BY c.id`, [req.user.id]);
  const subtotal = items.reduce((s, i) => s + i.price * i.qty, 0);
  let voucher = null; let discount = 0;
  if (req.session.voucher && items.length) {
    voucher = db.get('SELECT * FROM vouchers WHERE code = ? AND active = 1', [req.session.voucher]);
    if (voucher) discount = Math.round(subtotal * voucher.percent) / 100;
  }
  const restaurant = items.length ? db.get('SELECT * FROM restaurants WHERE id = ?', [items[0].restaurant_id]) : null;
  const fee = items.length ? DELIVERY_FEE : 0;
  return { items, subtotal, discount, voucher, fee, total: subtotal - discount + fee, restaurant, count: items.reduce((s, i) => s + i.qty, 0) };
}

router.use((req, res, next) => {
  res.locals.cartCount = db.get('SELECT COALESCE(SUM(qty),0) AS n FROM cart_items WHERE user_id = ?', [req.user.id]).n;
  next();
});

// ---------- Home ----------
router.get('/home', (req, res) => {
  const q = v.search(req.query.q);
  if (q === null) return res.status(400).render('error', { title: 'Error', status: 400, message: 'Search text is too long (max 50 characters).', ref: null });
  let results = null;
  if (q) {
    const like = `%${q.replace(/[%_\\]/g, (m) => '\\' + m)}%`;
    results = {
      dishes: db.all("SELECT * FROM dishes WHERE name LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' LIMIT 20", [like, like]),
      restaurants: db.all("SELECT * FROM restaurants WHERE name LIKE ? ESCAPE '\\' OR tagline LIKE ? ESCAPE '\\' LIMIT 20", [like, like]),
    };
    securityLog('SEARCH', req, { q });
  }
  const recommended = db.all('SELECT * FROM dishes WHERE recommended = 1 ORDER BY id LIMIT 6');
  res.render('home', { title: 'Home', q, results, recommended, categories: CATEGORIES, favs: favSet(req.user.id) });
});

// ---------- Category -> restaurants ----------
router.get('/category/:key', (req, res, next) => {
  const cat = CATEGORIES.find((c) => c.key === req.params.key);
  if (!cat) return notFound(next);
  const q = v.search(req.query.q) || '';
  const sort = v.oneOf(req.query.sort, ['rating', 'name']) || 'default';
  const like = `%${q.replace(/[%_\\]/g, (m) => '\\' + m)}%`;
  let sql = "SELECT * FROM restaurants WHERE category = ? AND (name LIKE ? ESCAPE '\\' OR tagline LIKE ? ESCAPE '\\')";
  // ORDER BY cannot be parameterized -> value comes from a fixed allow-list, never from the user directly
  sql += sort === 'rating' ? ' ORDER BY rating DESC' : sort === 'name' ? ' ORDER BY name' : ' ORDER BY id';
  const restaurants = db.all(sql, [cat.key, like, like]);
  res.render('category', { title: cat.title, cat, restaurants, q, sort });
});

// ---------- Restaurant ----------
router.get('/restaurant/:id', (req, res, next) => {
  const id = v.id(req.params.id);
  const r = id && db.get('SELECT * FROM restaurants WHERE id = ?', [id]);
  if (!r) return notFound(next);
  const offers = db.all('SELECT * FROM offers WHERE restaurant_id = ?', [id]);
  const dishes = db.all('SELECT * FROM dishes WHERE restaurant_id = ? ORDER BY id', [id]);
  res.render('restaurant', { title: r.name, r, offers, dishes });
});

// ---------- Dish ----------
router.get('/dish/:id', (req, res, next) => {
  const id = v.id(req.params.id);
  const d = id && db.get('SELECT d.*, r.name AS restaurant FROM dishes d JOIN restaurants r ON r.id = d.restaurant_id WHERE d.id = ?', [id]);
  if (!d) return notFound(next);
  res.render('dish', { title: d.name, d });
});

// ---------- Favorites ----------
router.post('/favorites/:id', (req, res, next) => {
  const id = v.id(req.params.id);
  if (!id || !db.get('SELECT id FROM dishes WHERE id = ?', [id])) return notFound(next);
  const exists = db.get('SELECT 1 AS x FROM favorites WHERE user_id = ? AND dish_id = ?', [req.user.id, id]);
  if (exists) db.run('DELETE FROM favorites WHERE user_id = ? AND dish_id = ?', [req.user.id, id]);
  else db.run('INSERT INTO favorites (user_id, dish_id) VALUES (?,?)', [req.user.id, id]);
  res.redirect(safeBack(req.body.back));
});

// ---------- Cart ----------
router.post('/cart/add', (req, res, next) => {
  const dishId = v.id(req.body.dish_id);
  const qty = v.int(req.body.qty ?? 1, 1, 20);
  const note = v.text(req.body.note, 200);
  if (!dishId || !qty || note === null) {
    req.flash('error', 'Invalid item or quantity (1-20).');
    return res.redirect(safeBack(req.body.back));
  }
  const dish = db.get('SELECT id, restaurant_id, name FROM dishes WHERE id = ?', [dishId]);
  if (!dish) return notFound(next);
  const first = db.get('SELECT d.restaurant_id FROM cart_items c JOIN dishes d ON d.id = c.dish_id WHERE c.user_id = ? LIMIT 1', [req.user.id]);
  if (first && first.restaurant_id !== dish.restaurant_id) {
    db.run('DELETE FROM cart_items WHERE user_id = ?', [req.user.id]);
    delete req.session.voucher;
    req.flash('info', 'Your cart had items from another restaurant, so it was replaced.');
  }
  const existing = db.get('SELECT id, qty FROM cart_items WHERE user_id = ? AND dish_id = ?', [req.user.id, dishId]);
  if (existing) db.run('UPDATE cart_items SET qty = ?, note = COALESCE(NULLIF(?, \'\'), note) WHERE id = ?', [Math.min(20, existing.qty + qty), note, existing.id]);
  else db.run('INSERT INTO cart_items (user_id, dish_id, qty, note) VALUES (?,?,?,?)', [req.user.id, dishId, qty, note]);
  if (!req.session.flash) req.flash('success', `${dish.name} added to your cart.`);
  res.redirect(safeBack(req.body.back, '/cart'));
});

router.get('/cart', (req, res) => {
  res.render('cart', { title: 'Cart', cart: cartSummary(req), note: req.session.cartNote || '' });
});

router.post('/cart/item/:id', (req, res) => {
  const id = v.id(req.params.id);
  const action = v.oneOf(req.body.action, ['inc', 'dec', 'remove']);
  // Ownership check: the item must belong to the logged-in user
  const item = id && db.get('SELECT * FROM cart_items WHERE id = ? AND user_id = ?', [id, req.user.id]);
  if (!item || !action) {
    securityLog('CART_ITEM_ACCESS_DENIED', req, { itemId: req.params.id }, 'WARN');
    return res.redirect('/cart');
  }
  const qty = action === 'inc' ? Math.min(20, item.qty + 1) : action === 'dec' ? item.qty - 1 : 0;
  if (qty <= 0) db.run('DELETE FROM cart_items WHERE id = ? AND user_id = ?', [id, req.user.id]);
  else db.run('UPDATE cart_items SET qty = ? WHERE id = ? AND user_id = ?', [qty, id, req.user.id]);
  res.redirect('/cart');
});

router.post('/cart', (req, res) => {
  const note = v.text(req.body.note, 300);
  const action = v.oneOf(req.body.action, ['voucher', 'checkout']);
  if (note === null || !action) { req.flash('error', 'Special request is too long (max 300 characters).'); return res.redirect('/cart'); }
  req.session.cartNote = note;
  if (action === 'voucher') {
    const code = v.voucher(req.body.voucher);
    const voucher = code && db.get('SELECT * FROM vouchers WHERE code = ? AND active = 1', [code]);
    if (voucher) { req.session.voucher = voucher.code; req.flash('success', `Voucher ${voucher.code} applied: ${voucher.percent}% off.`); }
    else { delete req.session.voucher; req.flash('error', 'Invalid or expired voucher code.'); }
    return res.redirect('/cart');
  }
  if (!cartSummary(req).items.length) { req.flash('error', 'Your cart is empty.'); return res.redirect('/cart'); }
  res.redirect('/checkout');
});

// ---------- Checkout ----------
router.get('/checkout', (req, res) => {
  const cart = cartSummary(req);
  if (!cart.items.length) return res.redirect('/cart');
  res.render('checkout', { title: 'Checkout', cart, payments: PAYMENTS });
});

router.post('/checkout', (req, res) => {
  const cart = cartSummary(req);
  const method = v.oneOf(req.body.payment, Object.keys(PAYMENTS));
  if (!cart.items.length) return res.redirect('/cart');
  if (!method) { req.flash('error', 'Please choose a payment method.'); return res.redirect('/checkout'); }
  // Prices are ALWAYS recalculated on the server from the DB (client cannot tamper with totals)
  const minutes = 18 + Math.floor(Math.random() * 20);
  const orderId = db.run(
    `INSERT INTO orders (user_id, restaurant_id, subtotal, delivery_fee, discount, total, payment_method, special_request, voucher, minutes)
     VALUES (?,?,?,?,?,?,?,?,?,?)`,
    [req.user.id, cart.restaurant.id, cart.subtotal, cart.fee, cart.discount, cart.total, method, req.session.cartNote || null, cart.voucher ? cart.voucher.code : null, minutes]).lastInsertRowid;
  cart.items.forEach((i) => db.run('INSERT INTO order_items (order_id, dish_id, name, price, qty, calories) VALUES (?,?,?,?,?,?)',
    [orderId, i.dish_id, i.name, i.price, i.qty, i.calories]));
  db.run('DELETE FROM cart_items WHERE user_id = ?', [req.user.id]);
  delete req.session.voucher; delete req.session.cartNote;
  securityLog('ORDER_PLACED', req, { orderId, total: cart.total, method });
  res.redirect(`/orders/${orderId}/status`);
});

// ---------- Orders ----------
// Authorization helper: customers can only see THEIR orders; admins can see all
function loadOrder(req, res, next) {
  const id = v.id(req.params.id);
  const order = id && db.get('SELECT o.*, r.name AS restaurant, r.image AS restaurant_image FROM orders o JOIN restaurants r ON r.id = o.restaurant_id WHERE o.id = ?', [id]);
  if (!order) return notFound(next);
  if (order.user_id !== req.user.id && req.user.role !== 'admin') {
    securityLog('ACCESS_DENIED_IDOR', req, { orderId: id, owner: order.user_id }, 'ALERT');
    const e = new Error('You do not have permission to view this order.'); e.status = 403; e.expose = true;
    return next(e);
  }
  req.order = order;
  next();
}

router.get('/orders', (req, res) => {
  const orders = db.all('SELECT o.*, r.name AS restaurant, r.image AS restaurant_image FROM orders o JOIN restaurants r ON r.id = o.restaurant_id WHERE o.user_id = ? ORDER BY o.created_at DESC', [req.user.id]);
  res.render('orders', { title: 'Your Orders', orders });
});

router.get('/orders/:id', loadOrder, (req, res) => {
  const items = db.all('SELECT * FROM order_items WHERE order_id = ?', [req.order.id]);
  res.render('order-details', { title: 'Order details', order: req.order, items, payments: PAYMENTS });
});

router.get('/orders/:id/status', loadOrder, (req, res) => {
  res.render('order-status', { title: 'Order Status', order: req.order });
});

router.post('/orders/:id/rate', loadOrder, (req, res) => {
  const rating = v.int(req.body.rating, 1, 5);
  if (!rating) { req.flash('error', 'Please choose 1 to 5 stars.'); return res.redirect(`/orders/${req.order.id}/status`); }
  db.run('UPDATE orders SET rating = ? WHERE id = ? AND user_id = ?', [rating, req.order.id, req.user.id]);
  req.flash('success', 'Thanks for rating your order!');
  res.redirect(`/orders/${req.order.id}/status`);
});

router.post('/orders/:id/reorder', loadOrder, (req, res) => {
  const items = db.all('SELECT * FROM order_items WHERE order_id = ? AND dish_id IS NOT NULL', [req.order.id]);
  db.run('DELETE FROM cart_items WHERE user_id = ?', [req.user.id]);
  items.forEach((i) => {
    if (db.get('SELECT id FROM dishes WHERE id = ?', [i.dish_id])) {
      db.run('INSERT INTO cart_items (user_id, dish_id, qty) VALUES (?,?,?)', [req.user.id, i.dish_id, i.qty]);
    }
  });
  req.flash('success', 'Items from your previous order were added to the cart.');
  res.redirect('/cart');
});

// ---------- Calorie tracker ----------
router.get('/tracker', (req, res) => {
  const date = today();
  const logs = db.all('SELECT * FROM food_log WHERE user_id = ? AND log_date = ? ORDER BY id', [req.user.id, date]);
  const eaten = logs.reduce((s, l) => s + l.calories, 0);
  const goal = req.user.calorie_goal;
  const meals = MEALS.map((m) => ({ ...m, logs: logs.filter((l) => l.meal === m.key) }));
  res.render('tracker', { title: 'Calorie Tracker', goal, eaten, remaining: goal - eaten, meals, editGoal: req.query.edit === '1' });
});

router.post('/tracker/goal', (req, res) => {
  const goal = v.int(req.body.goal, 1000, 6000);
  if (!goal) { req.flash('error', 'Daily goal must be between 1000 and 6000 kcal.'); return res.redirect('/tracker?edit=1'); }
  db.run('UPDATE users SET calorie_goal = ? WHERE id = ?', [goal, req.user.id]);
  req.flash('success', 'Daily goal updated.');
  res.redirect('/tracker');
});

router.get('/tracker/add', (req, res, next) => {
  const meal = MEALS.find((m) => m.key === req.query.meal);
  if (!meal) return notFound(next);
  const dishes = db.all('SELECT id, name, calories FROM dishes ORDER BY name');
  res.render('tracker-add', { title: 'Add food', meal, dishes });
});

router.post('/tracker/add', (req, res) => {
  const meal = v.oneOf(req.body.meal, MEALS.map((m) => m.key));
  let name; let calories;
  const dishId = req.body.dish_id ? v.id(req.body.dish_id) : null;
  if (dishId) {
    const d = db.get('SELECT name, calories FROM dishes WHERE id = ?', [dishId]);
    if (d) { name = d.name; calories = d.calories; }
  } else {
    name = v.text(req.body.name, 60, { required: true });
    calories = v.int(req.body.calories, 1, 3000);
  }
  if (!meal || !name || !calories) {
    req.flash('error', 'Enter a food name (max 60 chars) and calories between 1 and 3000.');
    return res.redirect(`/tracker/add?meal=${meal || 'breakfast'}`);
  }
  db.run('INSERT INTO food_log (user_id, meal, name, calories, log_date) VALUES (?,?,?,?,?)', [req.user.id, meal, name, calories, today()]);
  req.flash('success', `${name} added to ${meal}.`);
  res.redirect('/tracker');
});

router.post('/tracker/delete/:id', (req, res) => {
  const id = v.id(req.params.id);
  const r = id ? db.run('DELETE FROM food_log WHERE id = ? AND user_id = ?', [id, req.user.id]) : { changes: 0 };
  if (!r.changes) securityLog('FOODLOG_DELETE_DENIED', req, { id: req.params.id }, 'WARN');
  res.redirect('/tracker');
});

// ---------- Profile ----------
router.get('/profile', (req, res) => res.render('profile', { title: 'Profile' }));

router.post('/profile/avatar', upload.single('avatar'), verifyCsrfAfterUpload, (req, res, next) => {
  try {
    if (!req.file) { req.flash('error', 'Please choose an image.'); return res.redirect('/profile'); }
    const pathSaved = upload.saveImage(req, req.file);
    db.run('UPDATE users SET avatar = ? WHERE id = ?', [pathSaved, req.user.id]);
    req.flash('success', 'Profile photo updated.');
    res.redirect('/profile');
  } catch (e) {
    if (e.status === 400) { req.flash('error', e.message); return res.redirect('/profile'); }
    next(e);
  }
});

router.get('/vouchers', (req, res) => {
  res.render('simple', { title: 'Vouchers', kind: 'vouchers', vouchers: db.all('SELECT * FROM vouchers WHERE active = 1') });
});
router.get('/rewards', (req, res) => {
  const spent = db.get('SELECT COALESCE(SUM(total),0) AS s, COUNT(*) AS c FROM orders WHERE user_id = ?', [req.user.id]);
  res.render('simple', { title: 'Rewards', kind: 'rewards', points: Math.floor(spent.s / 10), orders: spent.c });
});
router.get('/help', (req, res) => res.render('simple', { title: 'Get help', kind: 'help' }));
router.get('/about', (req, res) => res.render('simple', { title: 'About app', kind: 'about' }));

module.exports = router;
