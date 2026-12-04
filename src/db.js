// =============================================================
//  Database layer (SQLite via sql.js — pure JavaScript, no native build)
//  SECURITY: every query in the project goes through all()/get()/run()
//  which ONLY accept parameterized SQL (? placeholders). User input is
//  never concatenated into SQL strings  ->  prevents SQL Injection.
// =============================================================
const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');

const DB_FILE = path.join(__dirname, '..', 'data', 'se7tak.db');
let db;
let saveTimer = null;

function persist() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
  }, 50);
}

function clean(params) {
  return params.map((p) => (p === undefined ? null : p));
}

function all(sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(clean(params));
  const rows = [];
  while (stmt.step()) rows.push(stmt.getAsObject());
  stmt.free();
  return rows;
}

function get(sql, params = []) {
  return all(sql, params)[0];
}

function run(sql, params = []) {
  db.run(sql, clean(params));
  const changes = db.getRowsModified();
  const id = db.exec('SELECT last_insert_rowid()')[0].values[0][0];
  persist();
  return { lastInsertRowid: id, changes };
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'customer' CHECK (role IN ('customer','admin')),
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  lock_until INTEGER NOT NULL DEFAULT 0,
  avatar TEXT,
  calorie_goal INTEGER NOT NULL DEFAULT 2560,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS password_resets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS restaurants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  category TEXT NOT NULL,
  tagline TEXT,
  eta TEXT,
  rating REAL,
  image TEXT
);
CREATE TABLE IF NOT EXISTS dishes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  restaurant_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  price REAL NOT NULL,
  calories INTEGER NOT NULL,
  fat INTEGER NOT NULL DEFAULT 0,
  protein INTEGER NOT NULL DEFAULT 0,
  rating REAL DEFAULT 4.5,
  image TEXT,
  recommended INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS offers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  restaurant_id INTEGER NOT NULL,
  badge TEXT, title TEXT, subtitle TEXT, image TEXT, badge_style TEXT
);
CREATE TABLE IF NOT EXISTS favorites (
  user_id INTEGER NOT NULL, dish_id INTEGER NOT NULL,
  PRIMARY KEY (user_id, dish_id)
);
CREATE TABLE IF NOT EXISTS cart_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  dish_id INTEGER NOT NULL,
  qty INTEGER NOT NULL,
  note TEXT
);
CREATE TABLE IF NOT EXISTS vouchers (
  code TEXT PRIMARY KEY, percent INTEGER NOT NULL, description TEXT, active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  restaurant_id INTEGER NOT NULL,
  subtotal REAL NOT NULL, delivery_fee REAL NOT NULL, discount REAL NOT NULL DEFAULT 0, total REAL NOT NULL,
  payment_method TEXT NOT NULL,
  special_request TEXT,
  voucher TEXT,
  status TEXT NOT NULL DEFAULT 'DELIVERED',
  minutes INTEGER,
  rating INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS order_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id INTEGER NOT NULL, dish_id INTEGER, name TEXT NOT NULL, price REAL NOT NULL, qty INTEGER NOT NULL, calories INTEGER
);
CREATE TABLE IF NOT EXISTS food_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  meal TEXT NOT NULL CHECK (meal IN ('breakfast','lunch','dinner','snacks')),
  name TEXT NOT NULL,
  calories INTEGER NOT NULL,
  log_date TEXT NOT NULL
);
`;

function seed() {
  const adminHash = bcrypt.hashSync('Admin@Se7tak2026', 12);
  const userHash = bcrypt.hashSync('Adam@Se7tak2026', 12);
  const user2Hash = bcrypt.hashSync('Sara@Se7tak2026', 12);
  run('INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)', ['Admin', 'admin@se7tak.com', adminHash, 'admin']);
  run('INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)', ['Adam', 'adam.sehtak@email.com', userHash, 'customer']);
  run('INSERT INTO users (name,email,password_hash,role) VALUES (?,?,?,?)', ['Sara', 'sara@email.com', user2Hash, 'customer']);

  const R = [
    // name, category, tagline, eta, rating, image
    ["Butcher's Burger", 'burgers', 'Premium Crafts', '20-30 min', 4.8, '/img/r-butchers.jpg'],
    ['Five Guys', 'burgers', 'Custom Patties', '25-35 min', 5.0, '/img/r-fiveguys.jpg'],
    ["McDonald's", 'burgers', 'Fast Food', '15-25 min', 3.2, '/img/r-mcd.jpg'],
    ["Willy's", 'burgers', 'Local Favorite', '30-40 min', 4.0, '/img/r-willys.jpg'],
    ['Green Bowl', 'healthy', 'Clean Eating', '20-30 min', 4.7, '/img/caesar-small.jpg'],
    ['Subway', 'healthy', 'Fresh Subs & Bowls', '15-25 min', 4.1, '/img/subway.jpg'],
    ['Pasta Bella', 'pasta', 'Italian Kitchen', '25-35 min', 4.6, '/img/pasta.jpg'],
    ['Ama Sushi', 'seafood', 'Japanese & Seafood', '30-45 min', 4.9, '/img/sushi.jpg'],
    ['Leafy Co.', 'salad', 'Salads & Smoothies', '15-20 min', 4.5, '/img/smoothie.jpg'],
  ];
  R.forEach((r) => run('INSERT INTO restaurants (name,category,tagline,eta,rating,image) VALUES (?,?,?,?,?,?)', r));

  const D = [
    // restaurant_id, name, description, price, kcal, fat, protein, rating, image, recommended
    [1, 'Caesar Salad', 'Classic Caesar with crisp romaine, parmesan shavings, house-made croutons, and creamy garlic dressing.', 200, 340, 18, 30, 4.7, '/img/caesar.jpg', 1],
    [1, 'BB Mushroom Burger', 'Grilled beef patty, sautéed mushrooms, melted swiss cheese and fresh lettuce on a toasted brioche bun.', 195, 480, 24, 32, 5.0, '/img/bb-burger.jpg', 0],
    [1, 'BBQ Wings', 'Crispy chicken wings glazed in smoky homemade BBQ sauce.', 120, 410, 22, 28, 4.2, '/img/wings.jpg', 0],
    [2, 'Mushroom Burger', 'Double smashed patties, cheddar, tomato, onions and our signature sauce.', 230, 480, 26, 35, 4.9, '/img/mushroom-burger.jpg', 1],
    [2, 'Classic Cheeseburger', 'Single patty, american cheese, pickles and ketchup.', 170, 520, 28, 27, 4.6, '/img/r-fiveguys.jpg', 0],
    [3, 'Big Burger Meal', 'Double beef burger with lettuce, cheese and special sauce.', 150, 560, 30, 26, 3.8, '/img/r-mcd.jpg', 0],
    [4, "Willy's Smash", 'Smashed beef patty, caramelised onions and cheddar.', 185, 530, 27, 30, 4.3, '/img/r-willys.jpg', 0],
    [5, 'Green Caesar Bowl', 'Romaine, grilled chicken, parmesan and light dressing.', 160, 310, 12, 28, 4.6, '/img/caesar-small.jpg', 0],
    [6, 'Chicken Teriyaki Bowl', 'Teriyaki chicken, veggies and rice.', 140, 420, 10, 30, 4.1, '/img/subway.jpg', 0],
    [7, 'Spaghetti Parmesan', 'Al dente spaghetti tossed with olive oil, garlic and aged parmesan.', 175, 450, 14, 16, 4.6, '/img/pasta.jpg', 1],
    [8, 'Salmon Sushi Platter', 'Chef selection of salmon nigiri and maki rolls.', 320, 380, 9, 26, 4.9, '/img/sushi.jpg', 0],
    [9, 'Berry Smoothie', 'Blueberries, raspberries, banana and greek yoghurt.', 90, 210, 3, 8, 4.5, '/img/smoothie.jpg', 1],
    [9, 'Caesar Salad', 'Light Caesar with romaine and parmesan.', 130, 240, 11, 14, 4.4, '/img/caesar-small.jpg', 0],
  ];
  D.forEach((d) => run('INSERT INTO dishes (restaurant_id,name,description,price,calories,fat,protein,rating,image,recommended) VALUES (?,?,?,?,?,?,?,?,?,?)', d));

  run('INSERT INTO offers (restaurant_id,badge,title,subtitle,image,badge_style) VALUES (?,?,?,?,?,?)', [1, 'BEST SELLER', 'Mushroom Swiss Deal', 'Save 20% on your first order', '/img/mushroom-burger.jpg', 'blue']);
  run('INSERT INTO offers (restaurant_id,badge,title,subtitle,image,badge_style) VALUES (?,?,?,?,?,?)', [1, 'SPICY COMBO', 'Wings Box', 'Limited time only', '/img/wings.jpg', 'orange']);
  run('INSERT INTO offers (restaurant_id,badge,title,subtitle,image,badge_style) VALUES (?,?,?,?,?,?)', [2, 'NEW', 'Double Stack', 'Free fries with every burger', '/img/mushroom-burger.jpg', 'blue']);

  run('INSERT INTO vouchers (code,percent,description) VALUES (?,?,?)', ['SE7TAK20', 20, '20% off your first order']);
  run('INSERT INTO vouchers (code,percent,description) VALUES (?,?,?)', ['HEALTHY10', 10, '10% off any order']);

  // Sample order history for Adam (user id 2) and Sara (user id 3) -> used for IDOR testing
  const o1 = run("INSERT INTO orders (user_id,restaurant_id,subtotal,delivery_fee,total,payment_method,special_request,minutes,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
    [2, 1, 430, 20, 450, 'cash', 'No onions please', 24, '2026-10-12 14:30:00']).lastInsertRowid;
  run('INSERT INTO order_items (order_id,dish_id,name,price,qty,calories) VALUES (?,?,?,?,?,?)', [o1, 2, 'BB Mushroom Burger', 195, 2, 480]);
  const o2 = run("INSERT INTO orders (user_id,restaurant_id,subtotal,delivery_fee,total,payment_method,minutes,created_at) VALUES (?,?,?,?,?,?,?,?)",
    [2, 8, 870, 20, 890, 'visa', 38, '2026-10-03 20:45:00']).lastInsertRowid;
  run('INSERT INTO order_items (order_id,dish_id,name,price,qty,calories) VALUES (?,?,?,?,?,?)', [o2, 11, 'Salmon Sushi Platter', 320, 2, 380]);
  const o3 = run("INSERT INTO orders (user_id,restaurant_id,subtotal,delivery_fee,total,payment_method,minutes,created_at) VALUES (?,?,?,?,?,?,?,?)",
    [2, 6, 260.5, 20, 280.5, 'ap', 19, '2026-10-08 12:15:00']).lastInsertRowid;
  run('INSERT INTO order_items (order_id,dish_id,name,price,qty,calories) VALUES (?,?,?,?,?,?)', [o3, 9, 'Chicken Teriyaki Bowl', 140, 2, 420]);
  const o4 = run("INSERT INTO orders (user_id,restaurant_id,subtotal,delivery_fee,total,payment_method,special_request,minutes,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
    [3, 7, 175, 20, 195, 'cash', 'Sara private note: leave at gate 3', 27, '2026-10-20 13:00:00']).lastInsertRowid;
  run('INSERT INTO order_items (order_id,dish_id,name,price,qty,calories) VALUES (?,?,?,?,?,?)', [o4, 10, 'Spaghetti Parmesan', 175, 1, 450]);
}

async function init() {
  const SQL = await initSqlJs();
  fs.mkdirSync(path.dirname(DB_FILE), { recursive: true });
  const exists = fs.existsSync(DB_FILE);
  db = exists ? new SQL.Database(fs.readFileSync(DB_FILE)) : new SQL.Database();
  db.run('PRAGMA foreign_keys = ON;');
  db.exec(SCHEMA);
  const count = get('SELECT COUNT(*) AS c FROM users').c;
  if (!count) {
    seed();
    console.log('[db] Database created and seeded.');
  }
  fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
}

function flush() {
  if (db) fs.writeFileSync(DB_FILE, Buffer.from(db.export()));
}

module.exports = { init, all, get, run, flush, DB_FILE };
