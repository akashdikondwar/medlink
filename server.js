const path = require('path');
const express = require('express');
const cors = require('cors');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const { v4: uuidv4 } = require('uuid');
const jwt = require('jsonwebtoken');

// if (process.env.NODE_ENV !== 'production') {
// }
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;
const SALT_ROUNDS = 10;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '8h';

const getJwtSecret = () => {
    const secret = process.env.JWT_SECRET;
    if (!secret) {
        console.error('FATAL ERROR: JWT_SECRET is missing from environment.');
        process.exit(1);
    }
    return secret;
};

// --- Middleware Setup ---
app.use(cors({
    origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(',').map(s => s.trim()).filter(Boolean) : true,
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization']
}));
app.use(express.json()); 

// --- Database Configuration ---
let pool;

const initializeDatabase = async () => {
    try {
        if (!process.env.DB_HOST || !process.env.DB_USER || !process.env.DB_PASSWORD || !process.env.DB_NAME) {
            console.error("FATAL ERROR: One or more MySQL connection environment variables are missing.");
            console.error("Please set DB_HOST, DB_USER, DB_PASSWORD, and DB_NAME.");
            process.exit(1); 
        }

        pool = mysql.createPool({
            host: process.env.DB_HOST,     
            port: process.env.DB_PORT || 3306,//default port for local DB
            user: process.env.DB_USER,         
            password: process.env.DB_PASSWORD, 
            database: process.env.DB_NAME,     
            waitForConnections: true,
            connectionLimit: 10,
            queueLimit: 0
        });

        console.log("Database pool created successfully.");
        getJwtSecret();
        await createTables();
        await setupDemoUser();
        await setupDemoPharmacist();
        if (!process.env.DEVICE_API_KEY) {
            console.warn('WARN: DEVICE_API_KEY is not set. Pharmacy/hardware GET access will require pharmacist/doctor JWTs (or set X-API-Key for device calls).');
        }

    } catch (error) {
        console.error("Failed to initialize database pool or run migrations:", error);
        process.exit(1);
    }
};

const createTables = async () => {
    console.log("Ensuring required tables exist...");
    await pool.execute(`
        CREATE TABLE IF NOT EXISTS Doctors (
            doctor_id VARCHAR(50) PRIMARY KEY,
            username VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            name VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    `);
    await pool.execute(`
        CREATE TABLE IF NOT EXISTS Patients (
            patient_id VARCHAR(50) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    `);
    // Stores the full prescription object as a JSON string
    await pool.execute(`
        CREATE TABLE IF NOT EXISTS Prescriptions (
            prescription_id VARCHAR(50) PRIMARY KEY,
            doctor_id VARCHAR(50) NOT NULL,
            patient_id VARCHAR(50) NOT NULL,
            prescription_json TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (doctor_id) REFERENCES Doctors(doctor_id),
            FOREIGN KEY (patient_id) REFERENCES Patients(patient_id)
        );
    `);
    await pool.execute(`
        CREATE TABLE IF NOT EXISTS Pharmacists (
            pharmacist_id VARCHAR(50) PRIMARY KEY,
            username VARCHAR(100) UNIQUE NOT NULL,
            password_hash VARCHAR(255) NOT NULL,
            name VARCHAR(255) NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
    `);
    console.log("Tables checked/created successfully.");
};

const normalizeTimeHHMM = (raw) => {
    const s = typeof raw === 'string' ? raw.trim() : '';
    const m = s.match(/^(\d{1,2}):(\d{2})$/);
    if (!m) return null;
    const h = parseInt(m[1], 10);
    const min = parseInt(m[2], 10);
    if (Number.isNaN(h) || Number.isNaN(min) || h < 0 || h > 23 || min < 0 || min > 59) return null;
    return `${String(h).padStart(2, '0')}:${String(min).padStart(2, '0')}`;
};

const normalizeMedicines = (medicines) => {
    if (!Array.isArray(medicines) || medicines.length === 0) {
        return { error: 'medicines must be a non-empty array.' };
    }
    // Prevent unbounded payloads / DB bloat
    if (medicines.length > 15) {
        return { error: 'Too many medicines. Maximum allowed is 15.' };
    }
    const normalized = [];
    for (const m of medicines) {
        if (!m || typeof m.name !== 'string' || !m.name.trim()) {
            return { error: 'Each medicine must have a non-empty name.' };
        }
        if (m.name.trim().length > 80) {
            return { error: 'Medicine name is too long (max 80 chars).' };
        }
        const qty = Number(m.quantity);
        if (!Number.isInteger(qty) || qty < 1) {
            return { error: 'Each medicine must have a positive integer quantity.' };
        }
        if (!Array.isArray(m.dosageTimings) || m.dosageTimings.length === 0) {
            return { error: 'Each medicine must have at least one dosage time (HH:MM).' };
        }
        const times = [];
        for (const t of m.dosageTimings) {
            const canonical = normalizeTimeHHMM(t);
            if (!canonical) {
                return { error: `Invalid time "${t}". Use 24-hour H:MM or HH:MM (e.g. 8:00, 22:30).` };
            }
            times.push(canonical);
        }
        if (times.length > 6) {
            return { error: 'Too many dosage times per medicine. Maximum allowed is 6.' };
        }
        const foodRelation = typeof m.foodRelation === 'string' ? m.foodRelation.trim() : '';
        if (!foodRelation) {
            return { error: 'Each medicine must specify before/after food (foodRelation).' };
        }
        if (foodRelation.length > 30) {
            return { error: 'Food relation is too long (max 30 chars).' };
        }
        normalized.push({
            name: m.name.trim(),
            quantity: qty,
            dosageTimings: [...new Set(times)],
            foodRelation
        });
    }
    return { medicines: normalized };
};

const requireAuthDoctor = (req, res, next) => {
    const header = req.headers.authorization || '';
    const [scheme, token] = header.split(/\s+/);
    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ success: false, message: 'Missing or invalid Authorization header.' });
    }
    try {
        const payload = jwt.verify(token, getJwtSecret());
        if (payload.role !== 'doctor' || !payload.sub) {
            return res.status(403).json({ success: false, message: 'Not a doctor token.' });
        }
        req.auth = payload;
        return next();
    } catch (e) {
        return res.status(401).json({ success: false, message: 'Invalid or expired token.' });
    }
};

/** Pharmacy portal, hardware, or doctor: X-API-Key, doctor JWT, or pharmacist JWT. */
const requireDoctorOrDeviceKey = (req, res, next) => {
    const deviceKey = process.env.DEVICE_API_KEY;
    const apiKeyHeader = req.headers['x-api-key'];
    const auth = req.headers.authorization || '';

    if (deviceKey && (apiKeyHeader === deviceKey || auth === `Bearer ${deviceKey}`)) {
        return next();
    }
    const parts = auth.split(/\s+/);
    if (parts[0] === 'Bearer' && parts[1]) {
        try {
            const payload = jwt.verify(parts[1], getJwtSecret());
            if ((payload.role === 'doctor' || payload.role === 'pharmacist') && payload.sub) {
                req.auth = payload;
                return next();
            }
        } catch (e) {
            return res.status(401).json({ success: false, message: 'Invalid or expired token.' });
        }
    }
    if (!deviceKey) {
        // If DEVICE_API_KEY is not set, we require an authenticated Bearer token.
        return res.status(401).json({
            success: false,
            message: 'Unauthorized. Send a valid Bearer token (doctor or pharmacist).'
        });
    }
    return res.status(401).json({
        success: false,
        message: 'Unauthorized. Send X-API-Key or a valid Bearer token (doctor or pharmacist).'
    });
};

const setupDemoUser = async () => {
    const demoUsername = 'demo_doc';
    const demoPassword = 'test_password';

    const [rows] = await pool.execute('SELECT doctor_id FROM Doctors WHERE username = ?', [demoUsername]);
    
    if (rows.length === 0) {
        const hashedPassword = await bcrypt.hash(demoPassword, SALT_ROUNDS);
        const demoDoctorId = uuidv4();
        await pool.execute(
            'INSERT INTO Doctors (doctor_id, username, password_hash, name) VALUES (?, ?, ?, ?)',
            [demoDoctorId, demoUsername, hashedPassword, 'Dr. Demo User']
        );
        console.log(`Demo user created: Username: ${demoUsername}, Password: ${demoPassword}`);
    } else {
        console.log(`Demo user (${demoUsername}) already exists.`);
    }
};

const setupDemoPharmacist = async () => {
    const demoUsername = 'demo_pharma';
    const demoPassword = 'test_password';

    const [rows] = await pool.execute('SELECT pharmacist_id FROM Pharmacists WHERE username = ?', [demoUsername]);

    if (rows.length === 0) {
        const hashedPassword = await bcrypt.hash(demoPassword, SALT_ROUNDS);
        const demoId = uuidv4();
        await pool.execute(
            'INSERT INTO Pharmacists (pharmacist_id, username, password_hash, name) VALUES (?, ?, ?, ?)',
            [demoId, demoUsername, hashedPassword, 'Demo Pharmacist']
        );
        console.log(`Demo pharmacist created: Username: ${demoUsername}, Password: ${demoPassword}`);
    } else {
        console.log(`Demo pharmacist (${demoUsername}) already exists.`);
    }
};

// =======================================================
//                    API ENDPOINTS
// =======================================================

/**
 * Endpoint 1: Register New Doctor
 * URL: POST /api/register-doctor
 */
app.post('/api/register-doctor', async (req, res) => {
    const { name, username, password } = req.body;

    if (!name || !username || !password) {
        return res.status(400).json({ success: false, message: 'Missing required fields.' });
    }

    try {
        // 1. Check if user exists
        const [rows] = await pool.execute(
            'SELECT doctor_id FROM Doctors WHERE username = ?',
            [username]
        );
        if (rows.length > 0) {
            return res.status(409).json({ success: false, message: 'Username already exists.' });
        }

        // 2. Hash password and insert
        const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
        const newDoctorId = uuidv4(); 
        
        await pool.execute(
            'INSERT INTO Doctors (doctor_id, username, password_hash, name) VALUES (?, ?, ?, ?)',
            [newDoctorId, username, hashedPassword, name]
        );

        console.log(`[DB] Registered new doctor: ${username}`);
        res.status(201).json({ success: true, message: 'Doctor registered successfully.', doctorId: newDoctorId });

    } catch (error) {
        console.error('Registration error:', error);
        res.status(500).json({ success: false, message: 'Server error during registration.' });
    }
});


/**
 * Endpoint 2: Doctor Login
 * URL: POST /api/login-doctor
 */
app.post('/api/login-doctor', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.status(400).json({ success: false, message: 'Missing username or password.' });
    }

    try {
        // 1. Find doctor by username
        const [rows] = await pool.execute(
            'SELECT doctor_id, password_hash, name FROM Doctors WHERE username = ?',
            [username]
        );

        const doctor = rows[0]; 

        if (doctor) {
            // 2. Compare the provided password with the stored hash
            const isMatch = await bcrypt.compare(password, doctor.password_hash);

            if (isMatch) {
                console.log(`[Auth] Doctor logged in: ${username}`);
                const token = jwt.sign(
                    { sub: doctor.doctor_id, name: doctor.name, role: 'doctor' },
                    getJwtSecret(),
                    { expiresIn: JWT_EXPIRES_IN }
                );
                return res.json({
                    success: true,
                    message: 'Login successful.',
                    token,
                    doctor: { id: doctor.doctor_id, name: doctor.name }
                });
            }
        }
        
        // If doctor not found or password doesn't match
        res.status(401).json({ success: false, message: 'Invalid credentials.' });

    } catch (error) {
        console.error('Login error:', error);
        res.status(500).json({ success: false, message: 'Server error during login.' });
    }
});

/**
 * Register pharmacist (same pattern as doctor registration).
 * URL: POST /api/register-pharmacist
 */
app.post('/api/register-pharmacist', async (req, res) => {
    const { name, username, password } = req.body;

    if (!name || !username || !password) {
        return res.status(400).json({ success: false, message: 'Missing required fields.' });
    }

    try {
        const [rows] = await pool.execute(
            'SELECT pharmacist_id FROM Pharmacists WHERE username = ?',
            [username]
        );
        if (rows.length > 0) {
            return res.status(409).json({ success: false, message: 'Username already exists.' });
        }

        const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
        const newId = uuidv4();

        await pool.execute(
            'INSERT INTO Pharmacists (pharmacist_id, username, password_hash, name) VALUES (?, ?, ?, ?)',
            [newId, username, hashedPassword, name]
        );

        console.log(`[DB] Registered new pharmacist: ${username}`);
        res.status(201).json({ success: true, message: 'Pharmacist registered successfully.', pharmacistId: newId });
    } catch (error) {
        console.error('Pharmacist registration error:', error);
        res.status(500).json({ success: false, message: 'Server error during registration.' });
    }
});

/**
 * Pharmacist login
 * URL: POST /api/login-pharmacist
 */
app.post('/api/login-pharmacist', async (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.status(400).json({ success: false, message: 'Missing username or password.' });
    }

    try {
        const [rows] = await pool.execute(
            'SELECT pharmacist_id, password_hash, name FROM Pharmacists WHERE username = ?',
            [username]
        );

        const pharmacist = rows[0];

        if (pharmacist) {
            const isMatch = await bcrypt.compare(password, pharmacist.password_hash);

            if (isMatch) {
                console.log(`[Auth] Pharmacist logged in: ${username}`);
                const token = jwt.sign(
                    { sub: pharmacist.pharmacist_id, name: pharmacist.name, role: 'pharmacist' },
                    getJwtSecret(),
                    { expiresIn: JWT_EXPIRES_IN }
                );
                return res.json({
                    success: true,
                    message: 'Login successful.',
                    token,
                    pharmacist: { id: pharmacist.pharmacist_id, name: pharmacist.name }
                });
            }
        }

        res.status(401).json({ success: false, message: 'Invalid credentials.' });
    } catch (error) {
        console.error('Pharmacist login error:', error);
        res.status(500).json({ success: false, message: 'Server error during login.' });
    }
});


/**
 * Endpoint 3: Store Prescription Details (JSON String Format)
 * URL: POST /api/prescribe-medicine
 * Uses a transaction to ensure Patient data consistency.
 */
app.post('/api/prescribe-medicine', requireAuthDoctor, async (req, res) => {
    const prescriptionData = req.body;
    const doctorId = req.auth.sub;
    const { patient } = prescriptionData;

    if (!patient || !patient.id || !patient.name || !prescriptionData.medicines || prescriptionData.medicines.length === 0) {
        return res.status(400).json({ success: false, message: 'Invalid or incomplete prescription data structure.' });
    }

    const patientId = String(patient.id).trim();
    const patientName = String(patient.name).trim();
    if (!patientId || patientId.length > 50) {
        return res.status(400).json({ success: false, message: 'Invalid patient.id (max 50 chars).' });
    }
    if (!patientName || patientName.length > 255) {
        return res.status(400).json({ success: false, message: 'Invalid patient.name (max 255 chars).' });
    }

    const norm = normalizeMedicines(prescriptionData.medicines);
    if (norm.error) {
        return res.status(400).json({ success: false, message: norm.error });
    }

    const serverEnforcedPrescription = {
        doctorId,
        doctorName: typeof prescriptionData.doctorName === 'string' ? prescriptionData.doctorName.trim() : req.auth.name,
        patient: {
            id: patientId,
            name: patientName
        },
        timestamp: prescriptionData.timestamp || new Date().toISOString(),
        medicines: norm.medicines
    };

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        // 1. UPSERT PATIENT: insert or refresh display name when ID matches
        await connection.execute(
            `INSERT INTO Patients (patient_id, name) VALUES (?, ?)
             ON DUPLICATE KEY UPDATE name = VALUES(name)`,
            [serverEnforcedPrescription.patient.id, serverEnforcedPrescription.patient.name]
        );

        // 2. INSERT PRESCRIPTION: Store the complex object as a JSON string (doctorId from token only)
        const prescriptionJson = JSON.stringify(serverEnforcedPrescription);
        const prescriptionId = uuidv4();

        await connection.execute(
            `INSERT INTO Prescriptions 
             (prescription_id, doctor_id, patient_id, prescription_json) 
             VALUES (?, ?, ?, ?)`,
            [prescriptionId, doctorId, serverEnforcedPrescription.patient.id, prescriptionJson]
        );
        
        await connection.commit();
        console.log(`[DB] Stored new prescription JSON (${prescriptionId}) for Patient ID: ${serverEnforcedPrescription.patient.id}`);
        
        res.status(201).json({ 
            success: true, 
            message: 'Prescription saved successfully.',
            prescriptionId: prescriptionId
        });

    } catch (error) {
        if (connection) {
            await connection.rollback();
        }
        console.error('Prescription storage error:', error);
        res.status(500).json({ success: false, message: 'Server error during prescription storage.' });
    } finally {
        if (connection) {
            connection.release();
        }
    }
});


/**
 * Endpoint 4: Fetch ALL Prescriptions by Patient and Doctor ID (JSON String Format)
 * URL: GET /api/fetch-prescriptions?patientId=...&doctorId=...
 */
app.get('/api/fetch-prescriptions', requireDoctorOrDeviceKey, async (req, res) => {
    const patientId = String(req.query.patientId || '').trim();

    if (!patientId) {
        return res.status(400).json({ success: false, message: 'patientId is required.' });
    }
    if (patientId.length > 50) {
        return res.status(400).json({ success: false, message: 'patientId is too long (max 50 chars).' });
    }

    try {
        // Confidentiality: doctors can only read prescriptions they created.
        // Pharmacists can read all (no pharmacy_id model yet).
        const isDoctor = req.auth && req.auth.role === 'doctor';
        const sql = isDoctor
            ? 'SELECT prescription_id, created_at, prescription_json FROM Prescriptions WHERE patient_id = ? AND doctor_id = ? ORDER BY created_at DESC'
            : 'SELECT prescription_id, created_at, prescription_json FROM Prescriptions WHERE patient_id = ? ORDER BY created_at DESC';
        const params = isDoctor ? [patientId, req.auth.sub] : [patientId];

        const [rows] = await pool.execute(sql, params);

        const toIso = (d) => (d instanceof Date ? d.toISOString() : String(d));

        const prescriptions = rows
            .map((row) => {
                try {
                    const body = JSON.parse(row.prescription_json);
                    return {
                        ...body,
                        prescriptionId: row.prescription_id,
                        issuedAt: toIso(row.created_at)
                    };
                } catch {
                    return null;
                }
            })
            .filter(Boolean);

        if (prescriptions.length > 0) {
            console.log(`[DB] Fetched ${prescriptions.length} full prescriptions for P: ${patientId}`);
        }
        res.json({
            success: true,
            message: prescriptions.length ? undefined : 'No prescriptions found for this patient.',
            prescriptions
        });

    } catch (error) {
        console.error('Fetch error:', error);
        res.status(500).json({ success: false, message: 'Server error during data fetch.' });
    }
});


/**
 * Endpoint 5: Fetch MOST RECENT Prescription by Patient ID
 * URL: GET /api/fetch-recent-prescription?patientId=...
 */
app.get('/api/fetch-recent-prescription', requireDoctorOrDeviceKey, async (req, res) => {
    const patientId = String(req.query.patientId || '').trim();

    if (!patientId) {
        return res.status(400).json({ success: false, message: 'patientId is required.' });
    }
    if (patientId.length > 50) {
        return res.status(400).json({ success: false, message: 'patientId is too long (max 50 chars).' });
    }

    try {
        // Confidentiality: doctors can only read prescriptions they created.
        // Pharmacists can read all (no pharmacy_id model yet).
        const isDoctor = req.auth && req.auth.role === 'doctor';
        const sql = isDoctor
            ? 'SELECT prescription_id, created_at, prescription_json FROM Prescriptions WHERE patient_id = ? AND doctor_id = ? ORDER BY created_at DESC LIMIT 1'
            : 'SELECT prescription_id, created_at, prescription_json FROM Prescriptions WHERE patient_id = ? ORDER BY created_at DESC LIMIT 1';
        const params = isDoctor ? [patientId, req.auth.sub] : [patientId];

        const [rows] = await pool.execute(sql, params);

        if (rows.length === 0) {
            return res.status(200).json({ success: true, message: 'No recent prescription found.', prescription: null });
        }

        const row = rows[0];
        const toIso = (d) => (d instanceof Date ? d.toISOString() : String(d));

        let prescription;
        try {
            const body = JSON.parse(row.prescription_json);
            prescription = {
                ...body,
                prescriptionId: row.prescription_id,
                issuedAt: toIso(row.created_at)
            };
        } catch (e) {
            console.error('Invalid prescription_json in DB:', e);
            return res.status(500).json({ success: false, message: 'Stored prescription data is corrupted.' });
        }
        console.log(`[DB] Fetched most recent prescription for P: ${patientId}`);
        
        res.json({ success: true, prescription: prescription });

    } catch (error) {
        console.error('Fetch recent error:', error);
        res.status(500).json({ success: false, message: 'Server error during data fetch.' });
    }
});


app.get('/', (_req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/pharmacy', (_req, res) => {
    res.sendFile(path.join(__dirname, 'pharmacy.html'));
});

// --- Server Startup ---
initializeDatabase().then(() => {
    app.listen(PORT, () => {
        console.log(`Server is running on port ${PORT}`);
        console.log(`Open http://localhost:${PORT}/ for the doctor portal.`);
        console.log(`Open http://localhost:${PORT}/pharmacy for the pharmacist portal.`);
        console.log('API Endpoints ready:');
        console.log(` - POST /api/register-doctor`);
        console.log(` - POST /api/login-doctor (bcrypt + JWT)`);
        console.log(` - POST /api/register-pharmacist`);
        console.log(` - POST /api/login-pharmacist (bcrypt + JWT)`);
        console.log(` - POST /api/prescribe-medicine (Bearer doctor JWT)`);
        console.log(` - GET /api/fetch-prescriptions (doctor / pharmacist JWT or X-API-Key if DEVICE_API_KEY set)`);
        console.log(` - GET /api/fetch-recent-prescription (same)`);
    });
});