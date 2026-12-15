# MediCare Connect

A starter capstone system with a shared API for a clinic web portal and a patient mobile app.

## Architecture
- `server/`: Node.js + Express + SQLite API, JWT authentication, role-based access.
- `web/`: React + Vite clinic portal (admin, receptionist, doctor views).
- `mobile/`: Expo React Native patient app.

## Demo accounts
The API seeds these accounts on first start (password: `Demo123!`):
- `admin@medicare.test` (admin)
- `doctor@medicare.test` (doctor)
- `staff@medicare.test` (staff)
- `patient@medicare.test` (patient)

## Run the API
```bash
cd server
cp .env.example .env
npm install
npm run dev
```
API runs at http://localhost:4000. SQLite database is created automatically.

## Run the web portal
```bash
cd web
npm install
npm run dev
```
Open http://localhost:5173. Configure `VITE_API_URL` in `.env` if needed.

## Run the mobile app
```bash
cd mobile
npm install
npx expo start
```
Set `EXPO_PUBLIC_API_URL` in `mobile/.env` to your computer's LAN IP, e.g. `http://192.168.1.10:4000` (not `localhost` when testing on a physical phone).

## Important deployment and safety notes
This is a functional capstone MVP, not a certified clinical system. Use synthetic/demo patient data only until a qualified team completes a privacy impact assessment, security review, backup/restore testing, access-control review, and applicable Philippine Data Privacy Act compliance work. Do not store diagnoses, prescriptions, or other real patient health information on an unreviewed public deployment. Production deployment should use HTTPS, managed PostgreSQL, encrypted backups, secrets management, audit logging, rate limiting, monitoring, and a tested incident-response process.
