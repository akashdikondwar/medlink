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
        await createTables();
        await setupDemoUser();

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
    console.log("Tables checked/created successfully.");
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
            return res.status(201).json({ success: false, message: 'Username already exists.' });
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
                return res.json({ success: true, message: 'Login successful.', doctor: { id: doctor.doctor_id, name: doctor.name } });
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
 * Endpoint 3: Store Prescription Details (JSON String Format)
 * URL: POST /api/prescribe-medicine
 * Uses a transaction to ensure Patient data consistency.
 */
app.post('/api/prescribe-medicine', async (req, res) => {
    const prescriptionData = req.body;
    const { doctorId, patient } = prescriptionData;

    if (!doctorId || !patient || !patient.id || !patient.name || !prescriptionData.medicines || prescriptionData.medicines.length === 0) {
        return res.status(400).json({ success: false, message: 'Invalid or incomplete prescription data structure.' });
    }

    let connection;
    try {
        connection = await pool.getConnection();
        await connection.beginTransaction();

        // 1. UPSERT PATIENT: Insert patient if they don't exist, ignore if they do.
        await connection.execute(
            `INSERT IGNORE INTO Patients (patient_id, name) VALUES (?, ?)`,
            [patient.id, patient.name]
        );
        // NOTE: For simplicity, we skip UPDATE. A real app would UPDATE patient name if IDs match.

        // 2. INSERT PRESCRIPTION: Store the complex object as a JSON string
        const prescriptionJson = JSON.stringify(prescriptionData);
        const prescriptionId = uuidv4();

        await connection.execute(
            `INSERT INTO Prescriptions 
             (prescription_id, doctor_id, patient_id, prescription_json) 
             VALUES (?, ?, ?, ?)`,
            [prescriptionId, doctorId, patient.id, prescriptionJson]
        );
        
        await connection.commit();
        console.log(`[DB] Stored new prescription JSON (${prescriptionId}) for Patient ID: ${patient.id}`);
        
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
app.get('/api/fetch-prescriptions', async (req, res) => {
    const { patientId } = req.query;

    if (!patientId) {
        return res.status(400).json({ success: false, message: 'patientId is required.' });
    }

    try {
        // REAL SQL QUERY: Select the JSON column based on the IDs
        const [rows] = await pool.execute(
            'SELECT prescription_json FROM Prescriptions WHERE patient_id = ? ORDER BY created_at DESC',
            [patientId]
        );

        // Parse the JSON string data fetched from the database
        const prescriptions = rows.map(row => JSON.parse(row.prescription_json));

        if (prescriptions.length > 0) {
            console.log(`[DB] Fetched ${prescriptions.length} full prescriptions for P: ${patientId}`);
            res.json({ success: true, prescriptions: prescriptions });
        } else {
            res.status(404).json({ success: true, message: 'No prescriptions found for this patient/doctor combination.', prescriptions: [] });
        }

    } catch (error) {
        console.error('Fetch error:', error);
        res.status(500).json({ success: false, message: 'Server error during data fetch.' });
    }
});


/**
 * Endpoint 5: Fetch MOST RECENT Prescription by Patient ID
 * URL: GET /api/fetch-recent-prescription?patientId=...
 */
app.get('/api/fetch-recent-prescription', async (req, res) => {
    const { patientId } = req.query;

    if (!patientId) {
        return res.status(400).json({ success: false, message: 'patientId is required.' });
    }

    try {
        // REAL SQL QUERY: Select the single most recent JSON prescription
        const [rows] = await pool.execute(
            'SELECT prescription_json FROM Prescriptions WHERE patient_id = ? ORDER BY created_at DESC LIMIT 1',
            [patientId]
        );

        if (rows.length === 0) {
            return res.status(200).json({ success: true, message: 'No recent prescription found.', prescription: null });
        }

        const prescription = JSON.parse(rows[0].prescription_json);
        console.log(`[DB] Fetched most recent prescription for P: ${patientId}`);
        
        res.json({ success: true, prescription: prescription });

    } catch (error) {
        console.error('Fetch recent error:', error);
        res.status(500).json({ success: false, message: 'Server error during data fetch.' });
    }
});


// --- Server Startup ---
initializeDatabase().then(() => {
    app.listen(PORT, () => {
        console.log(`Server is running on port ${PORT}`);
        console.log('API Endpoints ready:');
        console.log(` - POST /api/register-doctor`);
        console.log(` - POST /api/login-doctor (Secure, uses bcrypt)`);
        console.log(` - POST /api/prescribe-medicine`);
        console.log(` - GET /api/fetch-prescriptions`);
        console.log(` - GET /api/fetch-recent-prescription`);
    });
});