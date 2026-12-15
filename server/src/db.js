
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL environment variable is missing.');
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (
        role IN ('admin','doctor','staff','patient')
      ),
      phone TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS appointments (
      id SERIAL PRIMARY KEY,
      patient_id INTEGER NOT NULL REFERENCES users(id),
      doctor_id INTEGER REFERENCES users(id),
      appointment_date DATE NOT NULL,
      appointment_time TIME NOT NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending'
        CHECK (
          status IN (
            'Pending','Approved','Rejected','Completed','Cancelled'
          )
        ),
      notes TEXT DEFAULT '',
      created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS medical_records (
      id SERIAL PRIMARY KEY,
      patient_id INTEGER NOT NULL REFERENCES users(id),
      doctor_id INTEGER REFERENCES users(id),
      visit_date DATE NOT NULL,
      summary TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id SERIAL PRIMARY KEY,
      user_id INTEGER,
      action TEXT NOT NULL,
      entity TEXT NOT NULL,
      entity_id INTEGER,
      created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
    );
  `);

  const result = await pool.query(
    'SELECT COUNT(*)::int AS count FROM users'
  );

  if (result.rows[0].count === 0) {
    const hash = bcrypt.hashSync('Demo123!', 10);

    const demoUsers = [
      ['System Administrator', 'admin@medicare.test', 'admin', '09170000001'],
      ['Dr. Maria Santos', 'doctor@medicare.test', 'doctor', '09170000002'],
      ['Clinic Receptionist', 'staff@medicare.test', 'staff', '09170000003'],
      ['Juan Dela Cruz', 'patient@medicare.test', 'patient', '09170000004']
    ];

    for (const user of demoUsers) {
      await pool.query(
        `INSERT INTO users
          (name, email, password_hash, role, phone)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (email) DO NOTHING`,
        [...user.slice(0, 2), hash, ...user.slice(2)]
      );
    }

    console.log('Demo users created.');
  }

  console.log('PostgreSQL database initialized.');
}

module.exports = { pool, initDb };
