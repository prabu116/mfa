// server.js
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const bodyParser = require('body-parser');

const { authenticateToken } = require('./middleware/authMiddleware');
const authRoutes = require('./routes/auth');

const app = express();

// ✅ Middleware
app.use(cors({
  origin: process.env.FRONTEND_ORIGIN || 'http://localhost:4200',
  credentials: true
}));
app.use(bodyParser.json());
app.use(cookieParser());

// ✅ Routes
app.use('/api', authRoutes);

// ✅ Example protected route
app.get('/api/dashboard', authenticateToken, (req, res) => {
  res.json({ message: `Welcome ${req.user.username}, your token is valid!` });
});

// ✅ Start server
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
