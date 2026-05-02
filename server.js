// server.js
require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const app = express();

// Middleware
app.use(cors()); // Allows your React app to make requests to this server
app.use(express.json()); // Parses incoming JSON requests

// Connect to MongoDB
// You can use a local MongoDB instance or a free cluster on MongoDB Atlas
const MONGO_URI = process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/gymrat';
mongoose.connect(MONGO_URI)
  .then(() => console.log('Connected to MongoDB'))
  .catch(err => console.error('MongoDB connection error:', err));

// --- Mongoose Models ---
// Because your data structures are dynamic arrays and objects, 
// `{ strict: false }` allows MongoDB to save whatever JSON you send it.

const UserSchema = new mongoose.Schema({
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true }
});
const User = mongoose.model('User', UserSchema);

const ProgramSchema = new mongoose.Schema({
  userId: String, // Useful later when you add authentication
  name: String,
  startDate: Date,
  days: Array
}, { strict: false });
const Program = mongoose.model('Program', ProgramSchema);

const WorkoutLogSchema = new mongoose.Schema({
  userId: String,
  name: String,
  startTime: Date,
  endTime: Date,
  exercises: Array,
  logs: Object,
  warmupLogs: Object
}, { strict: false });
const WorkoutLog = mongoose.model('WorkoutLog', WorkoutLogSchema);

const ArchivedProgramSchema = new mongoose.Schema({
  userId: String,
  name: String,
  startDate: Date,
  archivedAt: Date,
  days: Array
}, { strict: false });
const ArchivedProgram = mongoose.model('ArchivedProgram', ArchivedProgramSchema);

const UpcomingProgramSchema = new mongoose.Schema({
  userId: String,
  name: String,
  startDate: Date,
  days: Array
}, { strict: false });
const UpcomingProgram = mongoose.model('UpcomingProgram', UpcomingProgramSchema);

// --- Auth Middleware ---
const authenticate = (req, res, next) => {
  const token = req.header('Authorization')?.replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'No token, authorization denied' });
  
  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'supersecretkey');
    req.user = decoded; // The decoded token will contain { userId: '...' }
    next();
  } catch (err) {
    res.status(401).json({ error: 'Token is not valid' });
  }
};

// --- Auth Routes ---
app.post('/api/register', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    // Hash the password securely
    const salt = await bcrypt.genSalt(10);
    const hashedPassword = await bcrypt.hash(password, salt);
    
    const newUser = new User({ email, password: hashedPassword });
    await newUser.save();
    
    // Generate a token
    const token = jwt.sign({ userId: newUser._id }, process.env.JWT_SECRET || 'supersecretkey');
    res.status(201).json({ token });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: 'Invalid credentials' });
    
    // Compare provided password with hashed password
    const isMatch = await bcrypt.compare(password, user.password);
    if (!isMatch) return res.status(400).json({ error: 'Invalid credentials' });
    
    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET || 'supersecretkey');
    res.json({ token });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/google-login', async (req, res) => {
  try {
    const { token } = req.body; // This is the Google access_token from the frontend

    // 1. Fetch user details from Google's UserInfo API
    const googleResponse = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${token}` }
    });
    
    if (!googleResponse.ok) {
      return res.status(400).json({ error: 'Failed to verify Google token' });
    }

    const googleUser = await googleResponse.json();
    const email = googleUser.email;

    // 2. Check if a user with this email already exists in our database
    let user = await User.findOne({ email });

    // 3. If they don't exist, create a new account for them seamlessly
    if (!user) {
      // Generate a strong random password for them behind the scenes
      const randomPassword = Math.random().toString(36).slice(-10) + Date.now().toString(36);
      const salt = await bcrypt.genSalt(10);
      const hashedPassword = await bcrypt.hash(randomPassword, salt);

      user = new User({ email, password: hashedPassword });
      await user.save();
    }

    // 4. Generate your standard GymRat JWT token for this user
    const jwtToken = jwt.sign(
      { userId: user._id }, 
      process.env.JWT_SECRET || 'supersecretkey'
    );
    
    // 5. Send it back to the frontend
    res.json({ token: jwtToken });

  } catch (err) {
    console.error("Google login error:", err);
    res.status(500).json({ error: 'Server error during Google login' });
  }
});

// --- API Endpoints ---

// 1. Get User's Workout Logs
app.get('/api/logs', authenticate, async (req, res) => {
  try {
    const logs = await WorkoutLog.find({ userId: req.user.userId }).sort({ endTime: -1 });
    res.json(logs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 2. Save a Finished Workout
app.post('/api/logs', authenticate, async (req, res) => {
  try {
    const newLog = new WorkoutLog({ ...req.body, userId: req.user.userId });
    await newLog.save();
    res.status(201).json(newLog);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 3. Delete a Workout Log
app.delete('/api/logs/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const deletedLog = await WorkoutLog.findOneAndDelete({ _id: id, userId: req.user.userId });
    if (!deletedLog) {
      return res.status(404).json({ error: 'Log not found' });
    }
    res.json({ message: 'Log deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 4. Update/Edit a Workout Log
app.put('/api/logs/:id', authenticate, async (req, res) => {
  try {
    const { id } = req.params;
    const updatedLog = await WorkoutLog.findOneAndUpdate(
      { _id: id, userId: req.user.userId },
      { ...req.body },
      { new: true } // Returns the modified document rather than the original
    );
    if (!updatedLog) {
      return res.status(404).json({ error: 'Log not found' });
    }
    res.json(updatedLog);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 5. Get User's Current Program
app.get('/api/program', authenticate, async (req, res) => {
  try {
    const program = await Program.findOne({ userId: req.user.userId });
    res.json(program);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 6. Update User's Program
app.post('/api/program', authenticate, async (req, res) => {
  try {
    const program = await Program.findOneAndUpdate(
      { userId: req.user.userId }, 
      { ...req.body, userId: req.user.userId }, 
      { new: true, upsert: true } // upsert creates it if it doesn't exist
    );
    res.json(program);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 7. Get Archived Programs
app.get('/api/archived-programs', authenticate, async (req, res) => {
  try {
    const programs = await ArchivedProgram.find({ userId: req.user.userId }).sort({ archivedAt: 1 });
    res.json(programs);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 8. Add Archived Program
app.post('/api/archived-programs', authenticate, async (req, res) => {
  try {
    const newArchived = new ArchivedProgram({ ...req.body, userId: req.user.userId });
    await newArchived.save();
    res.status(201).json(newArchived);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 9. Bulk Add Archived Programs (for import)
app.post('/api/archived-programs/bulk', authenticate, async (req, res) => {
  try {
    const programs = req.body.map(p => ({ ...p, userId: req.user.userId }));
    await ArchivedProgram.insertMany(programs);
    res.status(201).json({ message: 'Imported successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 10. Get Upcoming Program
app.get('/api/upcoming-program', authenticate, async (req, res) => {
  try {
    const program = await UpcomingProgram.findOne({ userId: req.user.userId });
    res.json(program);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 11. Update Upcoming Program
app.post('/api/upcoming-program', authenticate, async (req, res) => {
  try {
    const program = await UpcomingProgram.findOneAndUpdate(
      { userId: req.user.userId }, 
      { ...req.body, userId: req.user.userId }, 
      { new: true, upsert: true }
    );
    res.json(program);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 12. Delete Upcoming Program
app.delete('/api/upcoming-program', authenticate, async (req, res) => {
  try {
    await UpcomingProgram.findOneAndDelete({ userId: req.user.userId });
    res.json({ message: 'Deleted successfully' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Start Server
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`GymRat Backend running on http://localhost:${PORT}`);
});
