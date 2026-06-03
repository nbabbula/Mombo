/**
 * Mombo Auth Server
 * Express backend for signup / login
 * Run: node server.js  →  http://localhost:3000
 */

const express = require('express');
const bcrypt  = require('bcryptjs');
const jwt     = require('jsonwebtoken');
const cors    = require('cors');
const path    = require('path');

const app = express();

// ─── CONFIG ──────────────────────────────────────────────────────────────────
const MONGO_URI  = 'mongodb+srv://awskiro1_db_user:Mombo1234@mombo.yhdlgwv.mongodb.net/mombo_db?retryWrites=true&w=majority&appName=Mombo';
const DB_NAME    = 'mombo_db';
const JWT_SECRET = 'mombo_jwt_secret_2025';
const PORT       = 3000;

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname)));   // serve all HTML/images

// ─── DB SETUP ─────────────────────────────────────────────────────────────────
// In-memory store used as fallback when MongoDB is unavailable
const memUsers = [];   // [{ _id, firstName, lastName, email, phone, passwordHash, plan, walletBalance, createdAt }]
let db = null;
let usingMongo = false;

async function connectMongo() {
  try {
    const { MongoClient } = require('mongodb');
    const client = await MongoClient.connect(MONGO_URI, { serverSelectionTimeoutMS: 6000 });
    db = client.db(DB_NAME);
    usingMongo = true;
    console.log('✅  Connected to MongoDB Atlas — using cloud database');
  } catch (err) {
    usingMongo = false;
    console.warn('⚠️   MongoDB unavailable (' + err.message + ')');
    console.warn('     Running with in-memory store (data resets on restart).');
    console.warn('     Fix your Atlas password to persist data permanently.\n');
  }
}

// ─── DB HELPERS ───────────────────────────────────────────────────────────────
async function findUserByEmail(email) {
  if (usingMongo) return db.collection('users').findOne({ email });
  return memUsers.find(u => u.email === email) || null;
}

async function createUser(doc) {
  if (usingMongo) {
    const result = await db.collection('users').insertOne(doc);
    return result.insertedId.toString();
  }
  const id = 'mem_' + Date.now();
  memUsers.push({ ...doc, _id: id });
  return id;
}

// ─── ROUTES ───────────────────────────────────────────────────────────────────

/** POST /api/signup */
app.post('/api/signup', async (req, res) => {
  try {
    const { firstName, lastName, email, phone, password } = req.body;

    if (!firstName || !lastName || !email || !password)
      return res.status(400).json({ error: 'All required fields must be filled.' });
    if (password.length < 8)
      return res.status(400).json({ error: 'Password must be at least 8 characters.' });

    const normalEmail = email.toLowerCase().trim();
    const existing = await findUserByEmail(normalEmail);
    if (existing)
      return res.status(409).json({ error: 'An account with this email already exists.' });

    const passwordHash = await bcrypt.hash(password, 12);
    const userId = await createUser({
      firstName, lastName,
      email: normalEmail,
      phone: phone || null,
      passwordHash,
      plan: 'Basic',
      walletBalance: 0,
      createdAt: new Date()
    });

    const token = jwt.sign({ userId, email: normalEmail }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, userId, name: `${firstName} ${lastName}`, email: normalEmail });

  } catch (err) {
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

/** POST /api/login */
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password)
      return res.status(400).json({ error: 'Email and password are required.' });

    const normalEmail = email.toLowerCase().trim();
    const user = await findUserByEmail(normalEmail);
    if (!user)
      return res.status(401).json({ error: 'Invalid email or password.' });

    const match = await bcrypt.compare(password, user.passwordHash);
    if (!match)
      return res.status(401).json({ error: 'Invalid email or password.' });

    const userId = user._id ? user._id.toString() : user._id;
    const token  = jwt.sign({ userId, email: user.email }, JWT_SECRET, { expiresIn: '7d' });

    res.json({
      token, userId,
      name:  `${user.firstName} ${user.lastName}`,
      email: user.email
    });

  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Server error. Please try again.' });
  }
});

/** GET /api/health */
app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', mongo: usingMongo, port: PORT });
});

// ─── START ────────────────────────────────────────────────────────────────────
connectMongo().then(() => {
  app.listen(PORT, () => {
    console.log('');
    console.log('🚀  Mombo server is running!');
    console.log('');
    console.log('   Login page  →  http://localhost:3000/mombo_login.html');
    console.log('   Sign up     →  http://localhost:3000/mombo_signup.html');
    console.log('   Dashboard   →  http://localhost:3000/mombo_dashboard.html');
    console.log('   Landing     →  http://localhost:3000/mombo_landing_v2.html');
    console.log('');
  });
});
