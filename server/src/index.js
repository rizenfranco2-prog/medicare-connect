
require('dotenv').config();

const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { pool, initDb } = require('./db');

const app = express();
const PORT = process.env.PORT || 4000;
const SECRET = process.env.JWT_SECRET;

if (!SECRET || SECRET === 'development-only-secret-change-me') {
  throw new Error('Set a secure JWT_SECRET environment variable.');
}

app.use(helmet());

const origins = process.env.CLIENT_ORIGIN
  ? process.env.CLIENT_ORIGIN.split(',').map(x => x.trim())
  : true;

app.use(cors({ origin: origins }));
app.use(express.json({ limit: '100kb' }));

app.use('/api/', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 300
}));

const authLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20
});

const asyncRoute = fn => (req, res, next) => {
  Promise.resolve(fn(req, res, next)).catch(next);
};

const sign = u => jwt.sign(
  { id: u.id, role: u.role, name: u.name },
  SECRET,
  { expiresIn: '8h' }
);

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : '';

  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Please sign in again.' });
  }
}

function roles(...allowed) {
  return (req, res, next) =>
    allowed.includes(req.user.role)
      ? next()
      : res.status(403).json({
          error: 'You do not have permission to do that.'
        });
}

async function log(user, action, entity, id) {
  await pool.query(
    `INSERT INTO audit_logs
      (user_id, action, entity, entity_id)
     VALUES ($1, $2, $3, $4)`,
    [user.id, action, entity, id || null]
  );
}

function countValue(result) {
  return Number(result.rows[0].n);
}

app.get('/api/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'MediCare Connect API'
  });
});

// REGISTER
app.post('/api/auth/register', authLimit, asyncRoute(async (req, res) => {
  const { name, email, password, phone = '' } = req.body || {};

  if (
    !name ||
    !email ||
    !/^\S+@\S+\.\S+$/.test(email) ||
    !password ||
    password.length < 8
  ) {
    return res.status(400).json({
      error: 'Enter a name, valid email, and password with at least 8 characters.'
    });
  }

  const hash = bcrypt.hashSync(password, 10);

  try {
    const result = await pool.query(
      `INSERT INTO users
        (name, email, password_hash, role, phone)
       VALUES ($1, $2, $3, 'patient', $4)
       RETURNING id, name, email, role, phone`,
      [
        name.trim(),
        email.toLowerCase(),
        hash,
        phone
      ]
    );

    const user = result.rows[0];

    res.status(201).json({
      token: sign(user),
      user
    });
  } catch (e) {
    if (e.code === '23505') {
      return res.status(409).json({
        error: 'An account with that email may already exist.'
      });
    }
    throw e;
  }
}));

// LOGIN
app.post('/api/auth/login', authLimit, asyncRoute(async (req, res) => {
  const { email, password } = req.body || {};

  const result = await pool.query(
    'SELECT * FROM users WHERE email = $1',
    [String(email || '').toLowerCase()]
  );

  const u = result.rows[0];

  if (!u || !bcrypt.compareSync(password || '', u.password_hash)) {
    return res.status(401).json({
      error: 'Invalid email or password.'
    });
  }

  const user = {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role,
    phone: u.phone
  };

  res.json({
    token: sign(user),
    user
  });
}));

// CURRENT USER
app.get('/api/auth/me', auth, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `SELECT id, name, email, role, phone
     FROM users WHERE id = $1`,
    [req.user.id]
  );

  res.json({ user: result.rows[0] || null });
}));

// DASHBOARD
app.get('/api/dashboard', auth, asyncRoute(async (req, res) => {
  const total = await pool.query(
    'SELECT COUNT(*) AS n FROM appointments'
  );

  const pending = await pool.query(
    "SELECT COUNT(*) AS n FROM appointments WHERE status = 'Pending'"
  );

  const today = await pool.query(
    'SELECT COUNT(*) AS n FROM appointments WHERE appointment_date = CURRENT_DATE'
  );

  const patients = await pool.query(
    "SELECT COUNT(*) AS n FROM users WHERE role = 'patient'"
  );

  const recent = await pool.query(`
    SELECT a.*, p.name AS patient_name, d.name AS doctor_name
    FROM appointments a
    JOIN users p ON p.id = a.patient_id
    LEFT JOIN users d ON d.id = a.doctor_id
    ORDER BY a.created_at DESC
    LIMIT 8
  `);

  res.json({
    stats: {
      appointments: countValue(total),
      pending: countValue(pending),
      today: countValue(today),
      patients: countValue(patients)
    },
    recent: recent.rows
  });
}));

// DOCTORS
app.get('/api/doctors', auth, asyncRoute(async (req, res) => {
  const result = await pool.query(`
    SELECT id, name, email, phone
    FROM users
    WHERE role = 'doctor'
    ORDER BY name
  `);

  res.json({ doctors: result.rows });
}));

// PATIENTS
app.get('/api/patients', auth, roles('admin', 'staff', 'doctor'),
  asyncRoute(async (req, res) => {
    const result = await pool.query(`
      SELECT id, name, email, phone, created_at
      FROM users
      WHERE role = 'patient'
      ORDER BY name
    `);

    res.json({ patients: result.rows });
  })
);

// APPOINTMENTS LIST
app.get('/api/appointments', auth, asyncRoute(async (req, res) => {
  const sql = `
    SELECT a.*, p.name AS patient_name,
      p.email AS patient_email, d.name AS doctor_name
    FROM appointments a
    JOIN users p ON p.id = a.patient_id
    LEFT JOIN users d ON d.id = a.doctor_id
  `;

  let result;

  if (req.user.role === 'patient') {
    result = await pool.query(
      sql + `
        WHERE a.patient_id = $1
        ORDER BY a.appointment_date DESC, a.appointment_time DESC
      `,
      [req.user.id]
    );
  } else if (req.user.role === 'doctor') {
    result = await pool.query(
      sql + `
        WHERE a.doctor_id = $1 OR a.doctor_id IS NULL
        ORDER BY a.appointment_date, a.appointment_time
      `,
      [req.user.id]
    );
  } else {
    result = await pool.query(
      sql + `
        ORDER BY a.appointment_date DESC, a.appointment_time DESC
      `
    );
  }

  res.json({ appointments: result.rows });
}));

// CREATE APPOINTMENT
app.post('/api/appointments', auth, roles('patient', 'staff', 'admin'),
  asyncRoute(async (req, res) => {
    const {
      patient_id,
      doctor_id,
      appointment_date,
      appointment_time,
      reason
    } = req.body || {};

    const pid = req.user.role === 'patient'
      ? req.user.id
      : Number(patient_id);

    if (
      !pid ||
      !appointment_date ||
      !appointment_time ||
      typeof reason !== 'string' ||
      reason.trim().length < 3
    ) {
      return res.status(400).json({
        error: 'Patient, date, time, and reason are required.'
      });
    }

    if (appointment_date < new Date().toISOString().slice(0, 10)) {
      return res.status(400).json({
        error: 'Choose a future date.'
      });
    }

    const patient = await pool.query(
      "SELECT id FROM users WHERE id = $1 AND role = 'patient'",
      [pid]
    );

    if (!patient.rows.length) {
      return res.status(400).json({
        error: 'Patient account not found.'
      });
    }

    let doctorId = null;

    if (doctor_id) {
      doctorId = Number(doctor_id);

      const doctor = await pool.query(
        "SELECT id FROM users WHERE id = $1 AND role = 'doctor'",
        [doctorId]
      );

      if (!doctor.rows.length) {
        return res.status(400).json({
          error: 'Selected doctor not found.'
        });
      }
    }

    const result = await pool.query(
      `INSERT INTO appointments
        (patient_id, doctor_id, appointment_date, appointment_time, reason)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING *`,
      [pid, doctorId, appointment_date, appointment_time, reason.trim()]
    );

    const appointment = result.rows[0];

    await log(req.user, 'created', 'appointment', appointment.id);

    res.status(201).json({ appointment });
  })
);

// UPDATE APPOINTMENT STATUS
app.patch('/api/appointments/:id/status', auth,
  roles('admin', 'staff', 'doctor'),
  asyncRoute(async (req, res) => {
    const { status, notes = '' } = req.body || {};

    const allowed = ['Approved', 'Rejected', 'Completed', 'Cancelled'];

    if (!allowed.includes(status)) {
      return res.status(400).json({
        error: 'Invalid appointment status.'
      });
    }

    const id = Number(req.params.id);

    const existing = await pool.query(
      'SELECT * FROM appointments WHERE id = $1',
      [id]
    );

    const ap = existing.rows[0];

    if (!ap) {
      return res.status(404).json({
        error: 'Appointment not found.'
      });
    }

    if (req.user.role === 'doctor' && ap.doctor_id !== req.user.id) {
      return res.status(403).json({
        error: 'This appointment is not assigned to you.'
      });
    }

    const result = await pool.query(
      `UPDATE appointments
       SET status = $1, notes = $2
       WHERE id = $3
       RETURNING *`,
      [status, String(notes).slice(0, 1000), id]
    );

    await log(req.user, 'updated status', 'appointment', id);

    res.json({ appointment: result.rows[0] });
  })
);

// MEDICAL RECORDS LIST
app.get('/api/records', auth, asyncRoute(async (req, res) => {
  if (req.user.role === 'patient') {
    const result = await pool.query(`
      SELECT r.*, d.name AS doctor_name
      FROM medical_records r
      LEFT JOIN users d ON d.id = r.doctor_id
      WHERE r.patient_id = $1
      ORDER BY visit_date DESC
    `, [req.user.id]);

    return res.json({ records: result.rows });
  }

  if (!['admin', 'staff', 'doctor'].includes(req.user.role)) {
    return res.status(403).json({ error: 'Not allowed.' });
  }

  const result = await pool.query(`
    SELECT r.*, p.name AS patient_name, d.name AS doctor_name
    FROM medical_records r
    JOIN users p ON p.id = r.patient_id
    LEFT JOIN users d ON d.id = r.doctor_id
    ORDER BY visit_date DESC
  `);

  res.json({ records: result.rows });
}));

// CREATE MEDICAL RECORD
app.post('/api/records', auth, roles('doctor'),
  asyncRoute(async (req, res) => {
    const { patient_id, visit_date, summary } = req.body || {};

    if (
      !patient_id ||
      !visit_date ||
      typeof summary !== 'string' ||
      summary.trim().length < 3
    ) {
      return res.status(400).json({
        error: 'Patient, visit date, and summary are required.'
      });
    }

    const patient = await pool.query(
      "SELECT id FROM users WHERE id = $1 AND role = 'patient'",
      [Number(patient_id)]
    );

    if (!patient.rows.length) {
      return res.status(400).json({
        error: 'Patient not found.'
      });
    }

    const result = await pool.query(
      `INSERT INTO medical_records
        (patient_id, doctor_id, visit_date, summary)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [patient.rows[0].id, req.user.id, visit_date, summary.trim()]
    );

    const record = result.rows[0];

    await log(req.user, 'created', 'medical_record', record.id);

    res.status(201).json({ record });
  })
);

// USERS
app.get('/api/users', auth, roles('admin'),
  asyncRoute(async (req, res) => {
    const result = await pool.query(`
      SELECT id, name, email, role, phone, created_at
      FROM users
      ORDER BY created_at DESC
    `);

    res.json({ users: result.rows });
  })
);

// ERROR HANDLER
app.use((err, req, res, next) => {
  console.error('API error:', err);

  if (res.headersSent) {
    return next(err);
  }

  res.status(500).json({
    error: 'An internal server error occurred.'
  });
});

// START SERVER AFTER DATABASE INITIALIZATION
async function startServer() {
  try {
    await initDb();

    app.listen(PORT, '0.0.0.0', () => {
      console.log(`MediCare API listening on port ${PORT}`);
    });
  } catch (error) {
    console.error('Failed to start MediCare API:', error);
    process.exit(1);
  }
}

startServer();
