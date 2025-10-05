const db = require('../db');

async function saveRefreshToken(token, user_id, expires_at) {
  await db.query(
    'INSERT INTO auth_refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)',
    [token, user_id, expires_at]
  );
}

async function deleteRefreshToken(token) {
  await db.query('DELETE FROM auth_refresh_tokens WHERE token = ?', [token]);
}

async function isValidRefreshToken(token) {
  const [rows] = await db.query('SELECT * FROM auth_refresh_tokens WHERE token = ?', [token]);
  return rows.length > 0 ? rows[0] : null;
}

module.exports = { saveRefreshToken, deleteRefreshToken, isValidRefreshToken };
