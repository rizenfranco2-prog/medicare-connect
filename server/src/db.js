const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');
const db = new Database(
  process.env.DB_PATH || path.join(__dirname, '..', 'medicare.sqlite')
);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','doctor','staff','patient')),
 phone TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS appointments (
 id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id INTEGER NOT NULL REFERENCES users(id),
 doctor_id INTEGER REFERENCES users(id), appointment_date TEXT NOT NULL, appointment_time TEXT NOT NULL,
 reason TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Approved','Rejected','Completed','Cancelled')),
 notes TEXT DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS medical_records (
 id INTEGER PRIMARY KEY AUTOINCREMENT, patient_id INTEGER NOT NULL REFERENCES users(id),
 doctor_id INTEGER REFERENCES users(id), visit_date TEXT NOT NULL, summary TEXT NOT NULL,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS audit_logs (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT NOT NULL,
 entity TEXT NOT NULL, entity_id INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
if (!count) {
 const insert = db.prepare('INSERT INTO users(name,email,password_hash,role,phone) VALUES(?,?,?,?,?)');
 const hash = bcrypt.hashSync('Demo123!', 10);
 insert.run('System Administrator','admin@medicare.test',hash,'admin','09170000001');
 insert.run('Dr. Maria Santos','doctor@medicare.test',hash,'doctor','09170000002');
 insert.run('Clinic Receptionist','staff@medicare.test',hash,'staff','09170000003');
 insert.run('Juan Dela Cruz','patient@medicare.test',hash,'patient','09170000004');
}
module.exports = db;
