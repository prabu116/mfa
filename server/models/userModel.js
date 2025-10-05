const db = require('../db');

async function findUserByUsername(username) {
  const [rows] = await db.query('SELECT * FROM users WHERE username = ?', [username]);
  return rows[0];
}

async function saveUser({ username, password_hash, email, full_name, role }) {
  await db.query(
    `INSERT INTO users (username, password_hash, email, full_name, role)
     VALUES (?, ?, ?, ?, ?)`,
    [username, password_hash, email || null, full_name || null, role || 'inspector']
  );
}

async function logUserAction(user_id, action, ip_address, user_agent, status = 'SUCCESS') {
  try {
    await db.query(
      `INSERT INTO login_audit_logs (user_id, action, status, ip_address, user_agent)
       VALUES (?, ?, ?, ?, ?)`,
      [user_id, action, status, ip_address, user_agent]
    );
  } catch (err) {
    console.error('Error logging user action:', err);
  }
}


module.exports = { findUserByUsername, saveUser, logUserAction };
