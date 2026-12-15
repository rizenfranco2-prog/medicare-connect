require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');
const app = express();
const PORT = process.env.PORT || 4000;
const SECRET = process.env.JWT_SECRET || 'development-only-secret-change-me';
app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN ? process.env.CLIENT_ORIGIN.split(',') : true }));
app.use(express.json({ limit: '100kb' }));
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, limit: 300 }));
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20 });
const sign = u => jwt.sign({ id:u.id, role:u.role, name:u.name }, SECRET, { expiresIn:'8h' });
function auth(req,res,next){
 const h=req.headers.authorization||''; const token=h.startsWith('Bearer ')?h.slice(7):'';
 try { req.user=jwt.verify(token,SECRET); next(); } catch { res.status(401).json({error:'Please sign in again.'}); }
}
function roles(...allowed){ return (req,res,next)=> allowed.includes(req.user.role)?next():res.status(403).json({error:'You do not have permission to do that.'}); }
function log(user,action,entity,id){ db.prepare('INSERT INTO audit_logs(user_id,action,entity,entity_id) VALUES(?,?,?,?)').run(user.id,action,entity,id||null); }
app.get('/api/health',(req,res)=>res.json({status:'ok',service:'MediCare Connect API'}));
app.post('/api/auth/register',authLimit,(req,res)=>{
 const {name,email,password,phone=''}=req.body||{};
 if(!name||!email||!/^\S+@\S+\.\S+$/.test(email)||!password||password.length<8) return res.status(400).json({error:'Enter a name, valid email, and password with at least 8 characters.'});
 try { const hash=bcrypt.hashSync(password,10); const info=db.prepare("INSERT INTO users(name,email,password_hash,role,phone) VALUES(?,?,?,'patient',?)").run(name.trim(),email.toLowerCase(),hash,phone); const u=db.prepare('SELECT id,name,email,role,phone FROM users WHERE id=?').get(info.lastInsertRowid); res.status(201).json({token:sign(u),user:u}); }
 catch(e){res.status(409).json({error:'An account with that email may already exist.'});}
});
app.post('/api/auth/login',authLimit,(req,res)=>{
 const {email,password}=req.body||{}; const u=db.prepare('SELECT * FROM users WHERE email=?').get(String(email||'').toLowerCase());
 if(!u||!bcrypt.compareSync(password||'',u.password_hash)) return res.status(401).json({error:'Invalid email or password.'});
 const user={id:u.id,name:u.name,email:u.email,role:u.role,phone:u.phone}; res.json({token:sign(user),user});
});
app.get('/api/auth/me',auth,(req,res)=>{const u=db.prepare('SELECT id,name,email,role,phone FROM users WHERE id=?').get(req.user.id);res.json({user:u});});
app.get('/api/dashboard',auth,(req,res)=>{
 const total=db.prepare('SELECT COUNT(*) n FROM appointments').get().n;
 const pending=db.prepare("SELECT COUNT(*) n FROM appointments WHERE status='Pending'").get().n;
 const today=db.prepare("SELECT COUNT(*) n FROM appointments WHERE appointment_date=date('now','localtime')").get().n;
 const patients=db.prepare("SELECT COUNT(*) n FROM users WHERE role='patient'").get().n;
 const recent=db.prepare(`SELECT a.*,p.name patient_name,d.name doctor_name FROM appointments a JOIN users p ON p.id=a.patient_id LEFT JOIN users d ON d.id=a.doctor_id ORDER BY a.created_at DESC LIMIT 8`).all();
 res.json({stats:{appointments:total,pending,today,patients},recent});
});
app.get('/api/doctors',auth,(req,res)=>res.json({doctors:db.prepare("SELECT id,name,email,phone FROM users WHERE role='doctor' ORDER BY name").all()}));
app.get('/api/patients',auth,roles('admin','staff','doctor'),(req,res)=>res.json({patients:db.prepare("SELECT id,name,email,phone,created_at FROM users WHERE role='patient' ORDER BY name").all()}));
app.get('/api/appointments',auth,(req,res)=>{
 let sql=`SELECT a.*,p.name patient_name,p.email patient_email,d.name doctor_name FROM appointments a JOIN users p ON p.id=a.patient_id LEFT JOIN users d ON d.id=a.doctor_id`;
 let rows;
 if(req.user.role==='patient') rows=db.prepare(sql+' WHERE a.patient_id=? ORDER BY a.appointment_date DESC,a.appointment_time DESC').all(req.user.id);
 else if(req.user.role==='doctor') rows=db.prepare(sql+' WHERE a.doctor_id=? OR a.doctor_id IS NULL ORDER BY a.appointment_date,a.appointment_time').all(req.user.id);
 else rows=db.prepare(sql+' ORDER BY a.appointment_date DESC,a.appointment_time DESC').all();
 res.json({appointments:rows});
});
app.post('/api/appointments',auth,roles('patient','staff','admin'),(req,res)=>{
 const {patient_id,doctor_id,appointment_date,appointment_time,reason}=req.body||{};
 const pid=req.user.role==='patient'?req.user.id:Number(patient_id);
 if(!pid||!appointment_date||!appointment_time||!reason||reason.trim().length<3) return res.status(400).json({error:'Patient, date, time, and reason are required.'});
 if(appointment_date < new Date().toISOString().slice(0,10)) return res.status(400).json({error:'Choose a future date.'});
 const patient=db.prepare("SELECT id FROM users WHERE id=? AND role='patient'").get(pid); if(!patient)return res.status(400).json({error:'Patient account not found.'});
 if(doctor_id && !db.prepare("SELECT id FROM users WHERE id=? AND role='doctor'").get(Number(doctor_id))) return res.status(400).json({error:'Selected doctor not found.'});
 const info=db.prepare('INSERT INTO appointments(patient_id,doctor_id,appointment_date,appointment_time,reason) VALUES(?,?,?,?,?)').run(pid,doctor_id?Number(doctor_id):null,appointment_date,appointment_time,reason.trim());
 log(req.user,'created','appointment',info.lastInsertRowid); res.status(201).json({appointment:db.prepare('SELECT * FROM appointments WHERE id=?').get(info.lastInsertRowid)});
});
app.patch('/api/appointments/:id/status',auth,roles('admin','staff','doctor'),(req,res)=>{
 const {status,notes=''}=req.body||{}; const allowed=['Approved','Rejected','Completed','Cancelled'];
 if(!allowed.includes(status))return res.status(400).json({error:'Invalid appointment status.'});
 const ap=db.prepare('SELECT * FROM appointments WHERE id=?').get(Number(req.params.id)); if(!ap)return res.status(404).json({error:'Appointment not found.'});
 if(req.user.role==='doctor'&&ap.doctor_id!==req.user.id)return res.status(403).json({error:'This appointment is not assigned to you.'});
 db.prepare('UPDATE appointments SET status=?,notes=? WHERE id=?').run(status,String(notes).slice(0,1000),ap.id); log(req.user,'updated status','appointment',ap.id);
 res.json({appointment:db.prepare('SELECT * FROM appointments WHERE id=?').get(ap.id)});
});
app.get('/api/records',auth,(req,res)=>{
 if(req.user.role==='patient') return res.json({records:db.prepare('SELECT r.*,d.name doctor_name FROM medical_records r LEFT JOIN users d ON d.id=r.doctor_id WHERE r.patient_id=? ORDER BY visit_date DESC').all(req.user.id)});
 if(!['admin','staff','doctor'].includes(req.user.role))return res.status(403).json({error:'Not allowed.'});
 const records=db.prepare('SELECT r.*,p.name patient_name,d.name doctor_name FROM medical_records r JOIN users p ON p.id=r.patient_id LEFT JOIN users d ON d.id=r.doctor_id ORDER BY visit_date DESC').all();res.json({records});
});
app.post('/api/records',auth,roles('doctor'),(req,res)=>{
 const {patient_id,visit_date,summary}=req.body||{}; if(!patient_id||!visit_date||!summary||summary.trim().length<3)return res.status(400).json({error:'Patient, visit date, and summary are required.'});
 const p=db.prepare("SELECT id FROM users WHERE id=? AND role='patient'").get(Number(patient_id));if(!p)return res.status(400).json({error:'Patient not found.'});
 const info=db.prepare('INSERT INTO medical_records(patient_id,doctor_id,visit_date,summary) VALUES(?,?,?,?)').run(p.id,req.user.id,visit_date,summary.trim());log(req.user,'created','medical_record',info.lastInsertRowid);res.status(201).json({record:db.prepare('SELECT * FROM medical_records WHERE id=?').get(info.lastInsertRowid)});
});
app.get('/api/users',auth,roles('admin'),(req,res)=>res.json({users:db.prepare('SELECT id,name,email,role,phone,created_at FROM users ORDER BY created_at DESC').all()}));
app.listen(PORT, '0.0.0.0', () => {
  console.log(`MediCare API listening on port ${PORT}`);
});
