const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json({ limit: '50mb' })); // High limit for base64 photos

// ==========================================
// MONGODB CONNECTION
// ==========================================
let isConnected = false;
const connectDB = async () => {
  if (isConnected) return;
  if (!process.env.MONGODB_URI) throw new Error("Missing MONGODB_URI environment variable");
  await mongoose.connect(process.env.MONGODB_URI);
  isConnected = true;
};

// ==========================================
// SCHEMAS & MODELS
// ==========================================
const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  role: { type: String, enum: ['admin', 'member'], default: 'member' }
});
const User = mongoose.models.User || mongoose.model('User', userSchema);

const memberSchema = new mongoose.Schema({
  id: String, name: String, g: String, sps: [String],
  par: String, gen: Number, att: Boolean, ord: Number,
  by: String, notes: String, isRoot: Boolean
}, { strict: false });
const Member = mongoose.models.Member || mongoose.model('Member', memberSchema);

const photoSchema = new mongoose.Schema({
  memberId: String,
  data: String
});
const Photo = mongoose.models.Photo || mongoose.model('Photo', photoSchema);

// ==========================================
// MIDDLEWARE: AUTHENTICATION
// ==========================================
const JWT_SECRET = process.env.JWT_SECRET || 'family-tree-super-secret-key-2024';

const authMiddleware = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
};

const adminMiddleware = (req, res, next) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin privileges required' });
  next();
};

// ==========================================
// ROUTES: AUTH & USERS
// ==========================================
app.get('/api/auth/setup', async (req, res) => {
  try {
    await connectDB();
    const adminExists = await User.findOne({ role: 'admin' });
    if (adminExists) return res.status(400).json({ error: 'Admin already exists' });
    
    const hashedPassword = await bcrypt.hash('family2024', 10);
    await User.create({ username: 'admin', password: hashedPassword, role: 'admin' });
    
    const hashedMember = await bcrypt.hash('view2024', 10);
    await User.create({ username: 'member', password: hashedMember, role: 'member' });
    
    res.json({ message: 'Initial accounts created successfully.' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    await connectDB();
    const { username, password } = req.body;
    const user = await User.findOne({ username });
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(401).json({ error: 'Invalid credentials' });
    
    const token = jwt.sign({ id: user._id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, role: user.role, username: user.username });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/auth/users', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    await connectDB();
    const users = await User.find({}, '-password');
    res.json(users);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/users', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    await connectDB();
    const { username, password, role } = req.body;
    const exists = await User.findOne({ username });
    if (exists) return res.status(400).json({ error: 'Username already exists' });
    
    const hashedPassword = await bcrypt.hash(password, 10);
    await User.create({ username, password: hashedPassword, role });
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/auth/users/:id', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    await connectDB();
    const user = await User.findById(req.params.id);
    if (user.username === 'admin') return res.status(400).json({ error: 'Cannot delete primary admin' });
    await User.findByIdAndDelete(req.params.id);
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==========================================
// ROUTES: FAMILY TREE DATA
// ==========================================
app.get('/api/members', authMiddleware, async (req, res) => {
  try {
    await connectDB();
    const mbs = await Member.find({}, '-_id -__v').lean();
    const photos = await Photo.find({}).lean();
    
    const pics = {};
    photos.forEach(p => { pics[p.memberId] = p.data; });
    
    res.json({ mbs, pics });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/members', authMiddleware, adminMiddleware, async (req, res) => {
  try {
    await connectDB();
    const { mbs, pics } = req.body;
    
    // Sync Members
    await Member.deleteMany({});
    if (mbs && mbs.length > 0) await Member.insertMany(mbs);
    
    // Sync Photos
    const photoDocs = Object.keys(pics || {}).map(id => ({ memberId: id, data: pics[id] }));
    await Photo.deleteMany({});
    if (photoDocs.length > 0) await Photo.insertMany(photoDocs);
    
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

module.exports = app;
