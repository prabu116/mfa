const jwt = require('jsonwebtoken');
require('dotenv').config();

const SECRET_KEY = process.env.SECRET_KEY;
const REFRESH_KEY = process.env.REFRESH_KEY;

const generateAccessToken = (user) =>
  jwt.sign(user, SECRET_KEY, { expiresIn: '1m' });

const generateRefreshToken = (user) =>
  jwt.sign(user, REFRESH_KEY, { expiresIn: '2m' });

module.exports = { generateAccessToken, generateRefreshToken };
