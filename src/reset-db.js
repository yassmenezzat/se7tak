// npm run reset-db  ->  deletes the database so it is re-created & re-seeded on next start
const fs = require('fs');
const { DB_FILE } = require('./db');
if (fs.existsSync(DB_FILE)) fs.unlinkSync(DB_FILE);
console.log('Database removed. Run "npm start" to recreate it with demo data.');
