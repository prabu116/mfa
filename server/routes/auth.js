const express = require('express');
const router = express.Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const { generateAccessToken, generateRefreshToken } = require('../utils/tokenUtils');
const { findUserByUsername, saveUser, logUserAction } = require('../models/userModel');
const { saveRefreshToken, deleteRefreshToken, isValidRefreshToken } = require('../models/tokenModel');
const { authenticateToken } = require('../middleware/authMiddleware');
router.use(cookieParser());

// ---------------- REGISTER ----------------
router.post('/register', async (req, res) => {
  try {
    const { username, password, email, full_name, role } = req.body;
    const existing = await findUserByUsername(username);

    if (existing) {
      return res.status(400).json({ message: 'Username already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    await saveUser({ username, password_hash: hashedPassword, email, full_name, role });

    res.status(201).json({ message: 'User registered successfully' });
  } catch (err) {
    console.error('Register Error:', err);
    res.status(500).json({ message: 'Internal server error' });
  }
});

// ---------------- LOGIN ----------------
router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = await findUserByUsername(username);

 if (!user) {
  await logUserAction(null, 'LOGIN', req.ip, req.headers['user-agent'], 'FAILED');
  return res.status(401).json({ message: 'Invalid credentials' });
}

const valid = await bcrypt.compare(password, user.password_hash);
if (!valid) {
  await logUserAction(user.id, 'LOGIN', req.ip, req.headers['user-agent'], 'FAILED');
  return res.status(401).json({ message: 'Invalid credentials' });
}


  const accessToken = generateAccessToken({ id: user.id, username });
  const refreshToken = generateRefreshToken({ id: user.id, username });

  const decoded = jwt.decode(refreshToken);
  const expiresAt = new Date(decoded.exp * 1000);

  await saveRefreshToken(refreshToken, user.id, expiresAt);
  // await logUserAction(user.id, 'LOGIN', req.ip, req.headers['user-agent']);
  await logUserAction(user.id, 'LOGIN', req.ip, req.headers['user-agent'], 'SUCCESS');


  res.cookie('refreshToken', refreshToken, {
    httpOnly: true,
    secure: false,
    sameSite: 'lax',
    path: '/api/refresh'
  });

  res.json({ accessToken, role: user.role, full_name: user.full_name });
});


//--------------- LOGOUT ----------------
// ---------------- LOGOUT ----------------
router.post('/logout', async (req, res) => {
  try {
    const token = req.cookies?.refreshToken;

    if (!token) {
      // No cookie → Still log attempt for traceability
      await logUserAction(null, 'LOGOUT', req.ip, req.headers['user-agent'], 'FAILED');
      return res.status(400).json({ message: 'No refresh token found' });
    }

    // Decode token to get user info (even if expired)
    const decoded = jwt.decode(token);
    const userId = decoded?.id || null;

    // Delete the refresh token from DB (if valid)
    await deleteRefreshToken(token);

    // Log successful logout
    await logUserAction(userId, 'LOGOUT', req.ip, req.headers['user-agent'], 'SUCCESS');

    // Clear refresh token cookie
    res.clearCookie('refreshToken', { path: '/api/refresh' });

    res.json({ message: 'Logged out successfully' });
  } catch (err) {
    console.error('Logout Error:', err);
    await logUserAction(null, 'LOGOUT', req.ip, req.headers['user-agent'], 'FAILED');
    res.status(500).json({ message: 'Logout failed' });
  }
});


// ---------------- REFRESH ----------------
router.post('/refresh', async (req, res) => {
  const token = req.cookies?.refreshToken;
  if (!token) return res.status(401).json({ message: 'No refresh token' });

  const valid = await isValidRefreshToken(token);
  if (!valid) return res.status(403).json({ message: 'Invalid refresh token' });

  jwt.verify(token, process.env.REFRESH_KEY, async (err, user) => {
    if (err) {
      await deleteRefreshToken(token);
      res.clearCookie('refreshToken', { path: '/api/refresh' });
      return res.status(403).json({ message: 'Refresh token expired' });
    }

    await deleteRefreshToken(token);

    const newAccessToken = generateAccessToken({ id: user.id, username: user.username });
    const newRefreshToken = generateRefreshToken({ id: user.id, username: user.username });

    const decoded = jwt.decode(newRefreshToken);
    const expiresAt = new Date(decoded.exp * 1000);

    await saveRefreshToken(newRefreshToken, user.id, expiresAt);
    await logUserAction(user.id, 'REFRESH', req.ip, req.headers['user-agent']);

    res.cookie('refreshToken', newRefreshToken, {
      httpOnly: true,
      secure: false,
      sameSite: 'lax',
      path: '/api/refresh'
    });

    res.json({ accessToken: newAccessToken });
  });
});

// ---------------- LOGOUT ----------------
router.post('/logout', async (req, res) => {
  const token = req.cookies?.refreshToken;
  if (token) await deleteRefreshToken(token);

  res.clearCookie('refreshToken', { path: '/api/refresh' });
  res.json({ message: 'Logged out successfully' });
});

module.exports = router;
